package agent

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"rivetit-agent/internal/api"
)

// Instant job delivery (docs/rmm/INSTANT_JOBS.md): one waiting request to the server's always-on service. Its answer can only say "check for jobs now"; the agent
// then polls the ordinary, authenticated and signed job path, at a bounded rate. Whatever goes wrong here (no service, no route, a proxy that cuts the
// connection) costs nothing but this shortcut: the check-in loop does not know about it and works as before.

const (
	instantHoldMin = 10 * time.Second
	instantHoldMax = 55 * time.Second
	// The wait after the first failure is random within instantRetryBase and doubles up to instantRetryMax, so a fleet whose service restarted comes
	// back spread out.
	instantRetryBase = 20 * time.Second
	instantRetryMax  = 10 * time.Minute
	// instantNoRoute is the pause when the web server does not know the path: an administrator has to change something first.
	instantNoRoute = 15 * time.Minute
	// Polls caused by a signal: a burst, then one per instantPollEvery. A flood of signals (forged, replayed, or a broken service) stays below the
	// server's own limit of 120 job requests a minute.
	instantPollBurst = 20
	instantPollEvery = 2 * time.Second
	// jobsPerOffer is how many jobs the server hands out at once; a full answer means there may be more.
	jobsPerOffer = 5
)

// instant is the shared state: the check-in loop sets the ticket, the waiting loop uses it.
type instant struct {
	mu      sync.Mutex
	ticket  string
	hold    time.Duration
	changed chan struct{}      // buffered 1: a ticket arrived or went away
	cancel  context.CancelFunc // ends the current waiting request
	polls   chan struct{}      // buffered 1: a poll is wanted
	more    atomic.Bool        // a signal came while jobs were running or the offer was full: the server may hold back others until one ends

	// test hooks (zero = the constants)
	retryBase, retryMax, noRoute, pollEvery, minGap, sleepCheck, cutMin time.Duration
	wall                                                                func() time.Time
}

func newInstant() *instant {
	return &instant{changed: make(chan struct{}, 1), polls: make(chan struct{}, 1), retryBase: instantRetryBase, retryMax: instantRetryMax, noRoute: instantNoRoute,
		pollEvery: instantPollEvery, minGap: time.Second, sleepCheck: 15 * time.Second, cutMin: instantHoldMin, wall: time.Now}
}

// set installs the ticket of the latest check-in; "" switches instant delivery off and ends a waiting request at once.
func (i *instant) set(ticket string, hold time.Duration) {
	i.mu.Lock()
	same := i.ticket == ticket
	i.ticket, i.hold = ticket, min(max(hold, instantHoldMin), instantHoldMax)
	cancel := i.cancel
	i.mu.Unlock()
	if same {
		return
	}
	if ticket == "" && cancel != nil {
		cancel()
	}
	select {
	case i.changed <- struct{}{}:
	default:
	}
}

func (i *instant) current() (string, time.Duration) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.ticket, i.hold
}

// refuse forgets a ticket the service did not accept (unless a newer one arrived meanwhile); the next check-in brings another.
func (i *instant) refuse(ticket string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.ticket == ticket {
		i.ticket = ""
	}
}

func (i *instant) wantPoll() {
	select {
	case i.polls <- struct{}{}:
	default: // one is already waiting and will fetch this job too
	}
}

// jobDone is called whenever a job leaves the executor. The server offers a device only a few unfinished jobs at a time, so when more were queued than
// that, the end of one is the moment to ask again.
func (i *instant) jobDone() {
	if i.more.Swap(false) {
		i.wantPoll()
	}
}

// configureInstant applies the offer of a check-in response. It runs only while the LATEST response offered it.
func (a *Agent) configureInstant(resp *api.CheckinResponse) {
	a.mu.Lock()
	off := a.cfg.DisableInstant || a.cfg.DisableJobs
	a.mu.Unlock()
	if off || resp.Instant == nil || resp.Instant.Ticket == "" || len(resp.Instant.Ticket) > 512 || !hasFeature(resp.Features, api.FeatureInstant) {
		a.inst.set("", 0)
		return
	}
	a.inst.set(resp.Instant.Ticket, time.Duration(resp.Instant.HoldS)*time.Second)
}

// runInstant is the waiting loop; it returns when ctx ends.
func (a *Agent) runInstant(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Add(1)
	go func() { defer wg.Done(); a.pollOnSignal(ctx) }()

	i := a.inst
	var after int64
	failures, cuts, connected := 0, 0, false
	var holdCap time.Duration // a proxy on the way cuts longer waits (0 = unknown)
	for ctx.Err() == nil {
		ticket, hold := i.current()
		c := a.api()
		if ticket == "" || c == nil {
			failures = 0
			select {
			case <-ctx.Done():
			case <-i.changed:
			}
			continue
		}
		if holdCap > 0 {
			hold = min(hold, holdCap)
		}
		began := i.wall()
		ans, slept, err := a.waitOnce(ctx, c, ticket, after, hold)
		if ctx.Err() != nil {
			return
		}
		if t, _ := i.current(); t == "" {
			continue // switched off (or revoked) while waiting
		}
		took := i.wall().Sub(began)
		if err == nil {
			if !connected {
				a.log.Info("instant job delivery is active")
			}
			failures, cuts, connected = 0, 0, true
			if ans.CheckJobs {
				after = max(after, ans.At)
				i.wantPoll()
			}
			switch {
			case ans.RetryS > 0:
				a.instantPause(ctx, time.Duration(a.rand()*float64(min(time.Duration(ans.RetryS)*time.Second, i.retryMax))))
			case took < i.minGap: // never a busy loop, whatever the service answers
				a.instantPause(ctx, i.minGap-took)
			}
			continue
		}
		if slept { // the computer was asleep: the old connection is dead, the network is back (or soon will be)
			c.CloseWait()
			failures = 0
			a.instantPause(ctx, time.Duration(a.rand()*float64(i.retryBase/4)))
			continue
		}
		var ae *api.APIError
		errors.As(err, &ae)
		if connected {
			a.log.Info("instant job delivery interrupted; the check-ins deliver jobs meanwhile", "err", err)
			connected = false
		}
		switch {
		case ae != nil && ae.Status == 401:
			i.refuse(ticket)
			continue
		case ae != nil && ae.Status >= 300 && ae.Status < 500 && ae.Status != 408 && ae.Status != 429:
			a.instantPause(ctx, i.noRoute+time.Duration(a.rand()*float64(i.noRoute/3)))
			continue
		case (ae == nil || ae.Status == 0 || ae.Status == 408 || ae.Status == 504) && took >= i.cutMin && took < hold && hold > instantHoldMin:
			// It was waiting and something on the way ended it before its time. Once is a restarted web server; twice in a row is a proxy with a shorter limit:
			// ask for shorter waits instead of counting failures.
			if cuts++; cuts >= 2 {
				holdCap = max(instantHoldMin, took*3/4)
			}
			a.instantPause(ctx, time.Duration(a.rand()*float64(i.retryBase)))
			continue
		}
		d := time.Duration(a.rand() * float64(min(i.retryBase<<min(failures, 10), i.retryMax)))
		if ae != nil && ae.RetryAfter > 0 {
			d = max(d, ae.RetryAfter+time.Duration(a.rand()*float64(i.retryBase)))
		}
		failures++
		a.instantPause(ctx, max(d, i.minGap))
	}
}

// instantPause waits d or until ctx ends; a new ticket does not shorten it (every check-in brings one).
func (a *Agent) instantPause(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// waitOnce makes one waiting request. It gives up when the wall clock jumps ahead of the running time, which is what a resumed laptop looks like: its
// connection is dead, but nothing would say so for a long while.
func (a *Agent) waitOnce(ctx context.Context, c *api.Client, ticket string, after int64, hold time.Duration) (ans *api.InstantAnswer, slept bool, err error) {
	i := a.inst
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	i.mu.Lock()
	i.cancel = cancel
	gone := i.ticket == ""
	i.mu.Unlock()
	defer func() { i.mu.Lock(); i.cancel = nil; i.mu.Unlock() }()
	if gone {
		return nil, false, context.Canceled
	}
	done := make(chan struct{})
	watcher := make(chan bool, 1)
	go func() {
		t := time.NewTicker(i.sleepCheck)
		defer t.Stop()
		last := i.wall().Round(0) // Round(0) strips the monotonic reading: the comparison must see the time asleep
		for {
			select {
			case <-done:
				watcher <- false
				return
			case <-t.C:
				now := i.wall().Round(0)
				if now.Sub(last) > i.sleepCheck+30*time.Second {
					cancel()
					watcher <- true
					return
				}
				last = now
			}
		}
	}()
	ans, err = c.Instant(ctx, ticket, after, hold)
	close(done)
	slept = <-watcher
	return ans, slept && err != nil, err
}

// pollOnSignal turns signals into job polls, at a bounded rate. A signal that comes while the budget is empty is not lost: the poll happens as soon as it may.
func (a *Agent) pollOnSignal(ctx context.Context) {
	tokens, last := float64(instantPollBurst), time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.inst.polls:
		}
		for try := 0; ; try++ {
			now := time.Now()
			tokens, last = min(float64(instantPollBurst), tokens+float64(now.Sub(last))/float64(a.inst.pollEvery)), now
			if tokens < 1 {
				a.instantPause(ctx, time.Duration((1-tokens)*float64(a.inst.pollEvery))+time.Millisecond)
				now = time.Now()
				tokens, last = tokens+float64(now.Sub(last))/float64(a.inst.pollEvery), now
			}
			if ctx.Err() != nil {
				return
			}
			tokens--
			e := a.executor()
			busy := e != nil && !e.Idle()
			if busy { // before the poll: a job that ends during it must find the mark
				a.inst.more.Store(true)
			}
			n, err := a.pollJobs(ctx)
			if err == nil {
				if n >= jobsPerOffer {
					a.inst.more.Store(true)
				}
				if e != nil && e.Idle() {
					a.inst.jobDone() // the last job ended meanwhile: nothing else would ask again
				}
				break
			}
			if try >= 2 {
				break // the next check-in fetches it
			}
			a.instantPause(ctx, time.Duration((0.5+a.rand())*float64(a.inst.pollEvery)))
		}
	}
}
