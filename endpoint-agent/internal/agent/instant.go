package agent

import (
	"context"
	"encoding/json"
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
	// While waits are kept short, this many undisturbed ones in a row are the reason to try a longer one; twice as many after every setback, up to the limit
	// (about an hour of 11-second waits).
	holdCalm    = 10
	holdCalmMax = 320
)

// holdLimit is what the agent has learned about how long a request may wait before something on the way ends it. Two cuts in a row shorten the waits; they grow
// again, one step at a time, when the short ones stay undisturbed. A step that fails goes back at once and the next one is a longer time away, so a proxy that is
// there to stay costs one cut request now and then, and an outage does not shorten the waits for good.
type holdLimit struct {
	limit time.Duration // 0 = none known
	try   time.Duration // the longer wait being tried, 0 = none
	cuts  int
	calm  int // undisturbed waits since the last change
	need  int // how many it takes for the next step
}

// ask is how long the next request may wait when the server offers hold.
func (h *holdLimit) ask(hold time.Duration) time.Duration {
	if h.limit == 0 {
		return hold
	}
	return min(hold, max(h.limit, h.try))
}

// answered notes an answer; full: it came after the whole wait, hold: what the server offers.
func (h *holdLimit) answered(full bool, hold time.Duration) {
	h.cuts = 0
	if h.limit == 0 || !full {
		return
	}
	if h.try > 0 {
		h.limit, h.try, h.calm = h.try, 0, 0
		if h.limit >= hold {
			h.limit = 0
		}
		return
	}
	if h.calm++; h.calm >= h.need {
		h.try, h.calm = h.limit*2, 0
	}
}

// cut notes a request that was ended while it waited.
func (h *holdLimit) cut(took time.Duration) {
	h.calm = 0
	if h.try > 0 {
		h.try = 0
		h.need = min(h.need*2, holdCalmMax)
		return
	}
	if h.cuts++; h.cuts >= 2 {
		h.limit = max(instantHoldMin, took*3/4)
		h.need = min(max(h.need*2, holdCalm), holdCalmMax)
	}
}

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
	fullAt                                                              time.Duration // an answer after this long is a whole wait (0 = nine tenths of what was asked)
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
	var o api.InstantOffer
	if off || !hasFeature(resp.Features, api.FeatureInstant) || json.Unmarshal(resp.Instant, &o) != nil || o.Ticket == "" || len(o.Ticket) > 512 {
		a.inst.set("", 0)
		return
	}
	a.inst.set(o.Ticket, clampSeconds(o.HoldS, instantHoldMax))
}

// runInstant is the waiting loop; it returns when ctx ends.
func (a *Agent) runInstant(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Add(1)
	go func() { defer wg.Done(); a.pollOnSignal(ctx) }()

	i := a.inst
	var after int64
	failures, connected := 0, false
	var limit holdLimit
	for ctx.Err() == nil {
		ticket, offered := i.current()
		c := a.api()
		if ticket == "" || c == nil {
			failures = 0
			select {
			case <-ctx.Done():
			case <-i.changed:
			}
			continue
		}
		hold := limit.ask(offered)
		began := time.Now()
		ans, slept, err := a.waitOnce(ctx, c, ticket, after, hold)
		if ctx.Err() != nil {
			return
		}
		took := time.Since(began)
		var pause time.Duration
		if t, _ := i.current(); t == "" {
			// switched off (or revoked) while waiting
		} else if err == nil {
			if !connected {
				a.log.Info("instant job delivery is active")
			}
			failures, connected = 0, true
			fullAt := i.fullAt
			if fullAt == 0 {
				fullAt = hold * 9 / 10
			}
			limit.answered(took >= fullAt, offered)
			if ans.CheckJobs {
				after = ans.At // the service's own stamp, also when it is lower than the last one: its clock may have been set back
				i.wantPoll()
			}
			pause = a.within(clampSeconds(ans.RetryS, i.retryMax))
		} else {
			var ae *api.APIError
			errors.As(err, &ae)
			if connected && !slept {
				a.log.Info("instant job delivery interrupted; the check-ins deliver jobs meanwhile", "err", err)
				connected = false
			}
			switch {
			case slept: // the computer was asleep: the old connection is dead, the network is back (or soon will be)
				failures = 0
				pause = a.within(i.retryBase / 4)
			case ae != nil && ae.Status == 401:
				i.refuse(ticket)
			case ae != nil && ae.Status >= 300 && ae.Status < 500 && ae.Status != 408 && ae.Status != 429:
				pause = i.noRoute + a.within(i.noRoute/3)
			case ae != nil && (ae.Status == 0 && ae.Sent || ae.Status == 408 || ae.Status == 504) && took >= i.cutMin && took < hold && hold > instantHoldMin:
				// It was waiting and something on the way ended it before its time. Once is a restarted web server; twice in a row is a proxy with a shorter limit:
				// ask for shorter waits instead of counting failures, for as long as that is needed (holdLimit).
				limit.cut(took)
				pause = a.within(i.retryBase)
			default:
				limit.cuts = 0 // not two cuts in a row
				pause = a.within(min(i.retryBase<<min(failures, 10), i.retryMax))
				if ae != nil && ae.RetryAfter > 0 {
					pause = max(pause, ae.RetryAfter+a.within(i.retryBase))
				}
				failures++
			}
			// An agent that is not waiting keeps no connection: a fleet above the limit would otherwise use up the web server's connections with idle ones.
			c.CloseWait()
			took = 0
		}
		// The one place where the loop pauses: whatever was answered, two requests never begin less than minGap apart.
		a.instantPause(ctx, max(pause, i.minGap-took))
	}
}

// within is a random part of d.
func (a *Agent) within(d time.Duration) time.Duration { return time.Duration(a.rand() * float64(d)) }

// clampSeconds turns a number of seconds from the network into a duration between 0 and limit. It is bounded before the multiplication, which would overflow.
func clampSeconds(s int64, limit time.Duration) time.Duration {
	return min(time.Duration(min(max(s, 0), int64(24*time.Hour/time.Second)))*time.Second, limit)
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
