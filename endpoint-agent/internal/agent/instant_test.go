package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"rivetit-agent/internal/api"
)

// waitSrv plays the instant delivery service in front of the rig's ordinary server.
type waitSrv struct {
	mu      sync.Mutex
	auth    []string
	queries []string
	open    atomic.Int32
	answer  func(n int, w http.ResponseWriter, r *http.Request)
	fire    chan int64
}

func (w *waitSrv) count() int { w.mu.Lock(); defer w.mu.Unlock(); return len(w.auth) }

// hold is a service that answers when fire is sent to, like the real one.
func (w *waitSrv) hold(_ int, rw http.ResponseWriter, r *http.Request) {
	w.open.Add(1)
	defer w.open.Add(-1)
	select {
	case at := <-w.fire:
		json.NewEncoder(rw).Encode(map[string]any{"check_jobs": true, "at": at})
	case <-r.Context().Done():
	}
}

func instantRig(t *testing.T) (*rig, *waitSrv) {
	r := newRig(t)
	ws := &waitSrv{fire: make(chan int64)}
	ws.answer = ws.hold
	inner := r.s.ts.Config.Handler
	r.s.ts.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/api/v1/agent_instant" {
			inner.ServeHTTP(rw, q)
			return
		}
		ws.mu.Lock()
		ws.auth = append(ws.auth, q.Header.Get("Authorization"))
		ws.queries = append(ws.queries, q.URL.RawQuery)
		n, fn := len(ws.auth), ws.answer
		ws.mu.Unlock()
		fn(n, rw, q)
	})
	r.enroll()
	r.a.inst.retryBase, r.a.inst.retryMax, r.a.inst.noRoute, r.a.inst.minGap = 40*time.Millisecond, 200*time.Millisecond, 300*time.Millisecond, 5*time.Millisecond
	return r, ws
}

func (r *rig) startInstant(t *testing.T) context.CancelFunc {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.a.runInstant(ctx) }()
	stop := func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

func until(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

func instantOffer(ticket string) *api.CheckinResponse {
	return &api.CheckinResponse{Features: []string{api.FeatureInstant}, Instant: &api.InstantOffer{Ticket: ticket, HoldS: 50}}
}

func TestInstantSignalPollsTheJobPathWithinASecond(t *testing.T) {
	r, ws := instantRig(t)
	r.startInstant(t)
	time.Sleep(20 * time.Millisecond)
	if ws.count() != 0 {
		t.Fatal("no ticket, no connection")
	}
	r.a.configureInstant(instantOffer("it1.7.1.2.x"))
	until(t, "waiting request", func() bool { return ws.open.Load() == 1 })
	if r.s.hit("GET /api/v1/agent_jobs") != 0 {
		t.Fatal("no signal, no poll")
	}
	began := time.Now()
	ws.fire <- 1000
	until(t, "job poll", func() bool { return r.s.hit("GET /api/v1/agent_jobs") == 1 })
	if d := time.Since(began); d > time.Second {
		t.Errorf("poll came after %v", d)
	}
	until(t, "waiting again", func() bool { return ws.open.Load() == 1 && ws.count() == 2 })
	ws.mu.Lock()
	defer ws.mu.Unlock()
	for _, a := range ws.auth {
		if a != "Bearer it1.7.1.2.x" {
			t.Errorf("only the ticket may be sent to this endpoint, never the device token: %q", a)
		}
	}
	if ws.queries[0] != "hold=50&after=0" || ws.queries[1] != "hold=50&after=1000" {
		t.Errorf("queries %v", ws.queries)
	}
}

// Forged, repeated or replayed signals cost at most the burst and then one poll per interval.
func TestInstantSignalFloodIsBounded(t *testing.T) {
	r, ws := instantRig(t)
	r.a.inst.minGap = 0
	r.a.inst.pollEvery = 200 * time.Millisecond
	ws.answer = func(n int, w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"check_jobs": true, "at": n})
	}
	r.startInstant(t)
	r.a.configureInstant(instantOffer("t"))
	time.Sleep(time.Second)
	if n := r.s.hit("GET /api/v1/agent_jobs"); n < instantPollBurst || n > instantPollBurst+7 {
		t.Errorf("%d polls for %d signals in a second", n, ws.count())
	}
}

func TestInstantAnswersThatAreNotTheService(t *testing.T) {
	for name, fn := range map[string]func(http.ResponseWriter){
		"404":        func(w http.ResponseWriter) { w.WriteHeader(404) },
		"login page": func(w http.ResponseWriter) { w.Write([]byte("<html>please log in</html>")) },
		"redirect": func(w http.ResponseWriter) {
			w.Header().Set("Location", "https://example.invalid/")
			w.WriteHeader(302)
		},
		"other json": func(w http.ResponseWriter) { w.Write([]byte(`{"ok":true}`)) },
	} {
		t.Run(name, func(t *testing.T) {
			r, ws := instantRig(t)
			r.a.inst.noRoute = time.Hour
			ws.answer = func(_ int, w http.ResponseWriter, _ *http.Request) { fn(w) }
			r.startInstant(t)
			r.a.configureInstant(instantOffer("t"))
			until(t, "first request", func() bool { return ws.count() == 1 })
			time.Sleep(100 * time.Millisecond)
			if ws.count() != 1 || r.s.hit("GET /api/v1/agent_jobs") != 0 {
				t.Errorf("%d requests, %d polls", ws.count(), r.s.hit("GET /api/v1/agent_jobs"))
			}
		})
	}
}

func TestInstantRefusedTicketWaitsForTheNextCheckIn(t *testing.T) {
	r, ws := instantRig(t)
	ws.answer = func(n int, w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Authorization") != "Bearer new" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"x","code":"ticket_invalid"}`))
			return
		}
		ws.hold(n, w, q)
	}
	r.startInstant(t)
	r.a.configureInstant(instantOffer("old"))
	until(t, "refused", func() bool { return ws.count() == 1 })
	time.Sleep(60 * time.Millisecond)
	if ws.count() != 1 {
		t.Fatalf("a refused ticket was tried %d times", ws.count())
	}
	if r.a.token() == "" {
		t.Fatal("a refused ticket must not touch the device credential")
	}
	r.a.configureInstant(instantOffer("new"))
	until(t, "connected with the new ticket", func() bool { return ws.open.Load() == 1 })
}

func TestInstantServiceDownBacksOffAndRecovers(t *testing.T) {
	r, ws := instantRig(t)
	var up atomic.Bool
	ws.answer = func(n int, w http.ResponseWriter, q *http.Request) {
		if !up.Load() {
			w.WriteHeader(502)
			return
		}
		ws.hold(n, w, q)
	}
	r.startInstant(t)
	r.a.configureInstant(instantOffer("t"))
	time.Sleep(600 * time.Millisecond)
	if n := ws.count(); n < 2 || n > 14 { // 20, 40, 80, 100, 100 ... ms with the pinned random value
		t.Errorf("%d attempts in 600 ms", n)
	}
	up.Store(true)
	until(t, "recovered", func() bool { return ws.open.Load() == 1 })
	ws.fire <- 5
	until(t, "poll", func() bool { return r.s.hit("GET /api/v1/agent_jobs") == 1 })
}

func TestInstantStopsWhenNoLongerOfferedOrRevoked(t *testing.T) {
	r, ws := instantRig(t)
	r.startInstant(t)
	r.a.configureInstant(instantOffer("t"))
	until(t, "waiting", func() bool { return ws.open.Load() == 1 })
	r.a.configureInstant(&api.CheckinResponse{}) // the switch was turned off, or an older server
	until(t, "connection closed", func() bool { return ws.open.Load() == 0 })
	n := ws.count()
	time.Sleep(50 * time.Millisecond)
	if ws.count() != n {
		t.Error("still connecting")
	}
	r.a.configureInstant(instantOffer("t"))
	until(t, "waiting again", func() bool { return ws.open.Load() == 1 })
	r.a.goDormant("revoked")
	until(t, "closed on revocation", func() bool { return ws.open.Load() == 0 })
}

func TestInstantResumedLaptopReconnects(t *testing.T) {
	r, ws := instantRig(t)
	var ahead atomic.Int64
	r.a.inst.wall = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	r.a.inst.sleepCheck = 10 * time.Millisecond
	r.startInstant(t)
	r.a.configureInstant(instantOffer("t"))
	until(t, "waiting", func() bool { return ws.open.Load() == 1 })
	ahead.Store(int64(2 * time.Hour))
	until(t, "a new connection", func() bool { return ws.count() == 2 && ws.open.Load() == 1 })
}

func TestInstantCapabilityAndLocalSwitches(t *testing.T) {
	r := newRig(t)
	if !slices.Contains(r.a.capabilities(), api.FeatureInstant) {
		t.Error("not announced")
	}
	for _, set := range []func(*rig){
		func(r *rig) { c, _ := r.st.LoadConfig(); c.DisableInstant = true; r.st.SaveConfig(c) },
		func(r *rig) {
			c, _ := r.st.LoadConfig()
			c.DisableInstant = false
			c.DisableJobs = true
			r.st.SaveConfig(c)
		},
	} {
		set(r)
		a := r.newAgent()
		if got := a.capabilities(); slices.Contains(got, api.FeatureInstant) || !slices.Contains(got, "logs:collect") {
			t.Errorf("a local switch withdraws instant:jobs and nothing else: %v", got)
		}
		a.configureInstant(instantOffer("t"))
		if tk, _ := a.inst.current(); tk != "" {
			t.Error("a local switch overrides the server's offer")
		}
	}
}

// An agent keeps working when the member is missing, odd or offered without the feature.
func TestInstantOfferShapes(t *testing.T) {
	r := newRig(t)
	for i, resp := range []*api.CheckinResponse{
		{Instant: &api.InstantOffer{Ticket: "t"}},
		{Features: []string{api.FeatureInstant}},
		{Features: []string{api.FeatureInstant}, Instant: &api.InstantOffer{}},
	} {
		r.a.configureInstant(resp)
		if tk, _ := r.a.inst.current(); tk != "" {
			t.Errorf("case %d accepted", i)
		}
	}
	for in, want := range map[int]time.Duration{0: instantHoldMin, -5: instantHoldMin, 50: 50 * time.Second, 9999: instantHoldMax} {
		o := instantOffer("t" + strconv.Itoa(in))
		o.Instant.HoldS = in
		r.a.configureInstant(o)
		if _, h := r.a.inst.current(); h != want {
			t.Errorf("hold_s %d -> %v", in, h)
		}
	}
}

// A poll never runs between the idle check of a self-update and the restart, where the job it fetched would be killed.
func TestNoJobPollWhileARestartIsPending(t *testing.T) {
	r := newRig(t)
	r.enroll()
	r.a.mu.Lock()
	r.a.restart = true
	r.a.mu.Unlock()
	if n, err := r.a.pollJobs(context.Background()); n != 0 || err != nil || r.s.hit("GET /api/v1/agent_jobs") != 0 {
		t.Errorf("polled: %d %v", n, err)
	}
}

// More jobs queued than the server offers at once: the end of one asks for the next, and an idle device asks nothing.
func TestInstantAsksAgainWhenAJobEndsAndMoreMayWait(t *testing.T) {
	r, ws := instantRig(t)
	r.a.newExecutor(context.Background())
	r.startInstant(t)
	r.a.configureInstant(instantOffer("t"))
	until(t, "waiting", func() bool { return ws.open.Load() == 1 })
	r.a.executor().OnDone()
	time.Sleep(30 * time.Millisecond)
	if n := r.s.hit("GET /api/v1/agent_jobs"); n != 0 {
		t.Fatalf("a job ended and nothing was signalled: %d polls", n)
	}
	r.a.inst.more.Store(true)
	r.a.executor().OnDone()
	r.a.executor().OnDone()
	until(t, "one more poll", func() bool { return r.s.hit("GET /api/v1/agent_jobs") == 1 })
	time.Sleep(30 * time.Millisecond)
	if n := r.s.hit("GET /api/v1/agent_jobs"); n != 1 {
		t.Errorf("%d polls", n)
	}
}

// A proxy that cuts idle requests earlier than the hold time: the agent asks for shorter waits. One cut alone (a restarted web server) changes nothing.
func TestInstantShorterWaitsBehindAnImpatientProxy(t *testing.T) {
	r, ws := instantRig(t)
	r.a.inst.cutMin = 20 * time.Millisecond
	ws.answer = func(n int, w http.ResponseWriter, _ *http.Request) {
		if n == 2 {
			json.NewEncoder(w).Encode(map[string]any{"check_jobs": false})
			return
		}
		time.Sleep(40 * time.Millisecond)
		w.WriteHeader(504)
	}
	r.startInstant(t)
	r.a.configureInstant(instantOffer("t"))
	until(t, "five requests", func() bool { return ws.count() >= 5 })
	ws.mu.Lock()
	defer ws.mu.Unlock()
	for i, want := range []string{"hold=50&after=0", "hold=50&after=0", "hold=50&after=0", "hold=50&after=0", "hold=10&after=0"} {
		if ws.queries[i] != want {
			t.Errorf("request %d: %s, want %s", i+1, ws.queries[i], want)
		}
	}
}
