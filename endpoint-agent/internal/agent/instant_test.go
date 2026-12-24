package agent

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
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
	return &api.CheckinResponse{Features: []string{api.FeatureInstant}, Instant: json.RawMessage(`{"ticket":"` + ticket + `","hold_s":50}`)}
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
		{Instant: json.RawMessage(`{"ticket":"t","hold_s":50}`)},
		{Features: []string{api.FeatureInstant}},
		{Features: []string{api.FeatureInstant}, Instant: json.RawMessage(`{}`)},
		{Features: []string{api.FeatureInstant}, Instant: json.RawMessage(`"x"`)},
		{Features: []string{api.FeatureInstant}, Instant: json.RawMessage(`{"ticket":"t","hold_s":"soon"}`)},
	} {
		r.a.configureInstant(resp)
		if tk, _ := r.a.inst.current(); tk != "" {
			t.Errorf("case %d accepted", i)
		}
	}
	for in, want := range map[string]time.Duration{"0": instantHoldMin, "-5": instantHoldMin, "50": 50 * time.Second, "9999": instantHoldMax, "9223372036854775807": instantHoldMax} {
		o := instantOffer("t" + in)
		o.Instant = json.RawMessage(`{"ticket":"t` + in + `","hold_s":` + in + `}`)
		r.a.configureInstant(o)
		if _, h := r.a.inst.current(); h != want {
			t.Errorf("hold_s %s -> %v", in, h)
		}
	}
}

// Whatever retry_s says, requests stay at least the minimum gap apart (a huge value once overflowed into a negative pause).
func TestInstantOddRetryValuesNeverSpin(t *testing.T) {
	for _, v := range []string{"-1", "0", "9223372036854775807", "10000000000", "-9223372036854775808", "1e300", `"soon"`, "null", "[]"} {
		for _, signal := range []string{"false", "true"} {
			t.Run(v+"/"+signal, func(t *testing.T) {
				r, ws := instantRig(t)
				r.a.inst.minGap = 50 * time.Millisecond
				ws.answer = func(_ int, w http.ResponseWriter, _ *http.Request) {
					w.Write([]byte(`{"check_jobs":` + signal + `,"at":5,"retry_s":` + v + `}`))
				}
				r.startInstant(t)
				r.a.configureInstant(instantOffer("t"))
				time.Sleep(400 * time.Millisecond)
				if n := ws.count(); n < 1 || n > 9 {
					t.Errorf("%d requests in 400 ms with a minimum gap of 50 ms", n)
				}
			})
		}
	}
	for in, want := range map[int64]time.Duration{-1 << 63: 0, -1: 0, 0: 0, 7: 7 * time.Second, 1<<63 - 1: time.Minute} {
		if got := clampSeconds(in, time.Minute); got != want {
			t.Errorf("clampSeconds(%d) = %v", in, got)
		}
	}
}

// Every kind of error also keeps the gap, even with no random back-off at all.
func TestInstantErrorsKeepTheMinimumGap(t *testing.T) {
	for _, code := range []int{401, 404, 429, 500, 502, 503, 504} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			r, ws := instantRig(t)
			r.a.o.Rand = func() float64 { return 0 }
			r.a.inst.minGap, r.a.inst.noRoute = 50*time.Millisecond, 0
			ws.answer = func(_ int, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
			r.startInstant(t)
			for i := 0; i < 40; i++ { // a new ticket all the time, so that a 401 is tried again too
				r.a.configureInstant(instantOffer("t" + strconv.Itoa(i)))
				time.Sleep(10 * time.Millisecond)
			}
			if n := ws.count(); n < 2 || n > 10 {
				t.Errorf("%d requests in 400 ms", n)
			}
		})
	}
}

// `after` is what the service said last, also when that is lower: its clock was set back.
func TestInstantAfterFollowsTheService(t *testing.T) {
	r, ws := instantRig(t)
	r.startInstant(t)
	r.a.configureInstant(instantOffer("t"))
	ws.fire <- 999999999999999
	ws.fire <- 1000
	until(t, "third request", func() bool { return ws.count() == 3 })
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if ws.queries[1] != "hold=50&after=999999999999999" || ws.queries[2] != "hold=50&after=1000" {
		t.Errorf("queries %v", ws.queries)
	}
}

// A refused agent keeps no idle connection at the web server.
func TestInstantRefusedAgentClosesItsConnection(t *testing.T) {
	r, ws := instantRig(t)
	closed := make(chan error, 1)
	ws.answer = func(_ int, w http.ResponseWriter, _ *http.Request) {
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			closed <- err
			return
		}
		defer c.Close()
		// an ordinary keep-alive answer: only the client can end this connection
		io.WriteString(c, "HTTP/1.1 503 Refused\r\nRetry-After: 300\r\nContent-Length: 2\r\n\r\n{}")
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, err = c.Read(make([]byte, 1))
		closed <- err
	}
	r.startInstant(t)
	r.a.configureInstant(instantOffer("t"))
	if err := <-closed; !errors.Is(err, io.EOF) {
		t.Errorf("the connection was kept: %v", err)
	}
	if ws.count() != 1 {
		t.Errorf("%d requests: Retry-After was not honoured", ws.count())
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

// After an outage the waits are long again; a proxy that keeps cutting them is asked less and less often.
func TestInstantHoldLimitRecoversWithoutFlapping(t *testing.T) {
	const hold = 50 * time.Second
	// waits plays n requests against a way that ends a wait after proxy (0 = nothing does) and returns how many were cut.
	waits := func(h *holdLimit, n int, proxy time.Duration) (cuts int) {
		for ; n > 0; n-- {
			if ask := h.ask(hold); proxy > 0 && ask > proxy {
				h.cut(proxy)
				cuts++
			} else {
				h.answered(true, hold)
			}
		}
		return cuts
	}
	var h holdLimit
	waits(&h, 2, 15*time.Second)
	if h.ask(hold) != 15*time.Second*3/4 {
		t.Fatalf("after two cuts: %v", h.ask(hold))
	}
	if waits(&h, holdCalm-1, 0); h.ask(hold) != 15*time.Second*3/4 {
		t.Fatalf("too early: %v", h.ask(hold))
	}
	last := h.ask(hold)
	for i := 0; i < 40; i++ {
		waits(&h, 1, 0)
		if now := h.ask(hold); now < last {
			t.Fatalf("shorter again: %v after %v", now, last)
		} else {
			last = now
		}
	}
	if last != hold {
		t.Fatalf("the outage still shortens the waits: %v", last)
	}

	h = holdLimit{}
	waits(&h, 2, 30*time.Second)
	if cuts := waits(&h, 2000, 30*time.Second); cuts > 11 || cuts < 3 {
		t.Errorf("a proxy that stays was tried %d times in 2000 waits", cuts)
	}
	if h.ask(30*time.Second) > 30*time.Second || h.limit > 30*time.Second {
		t.Errorf("limit %v", h.limit)
	}
	waits(&h, 3*holdCalmMax, 0)
	if h.ask(hold) != hold {
		t.Errorf("the proxy is gone: %v", h.ask(hold))
	}

	// a signal is an early answer: it says nothing about long waits
	h = holdLimit{}
	waits(&h, 2, 15*time.Second)
	for i := 0; i < 100; i++ {
		h.answered(false, hold)
	}
	if h.ask(hold) == hold || h.try != 0 {
		t.Errorf("signals counted as undisturbed waits: %+v", h)
	}
}

// The loop itself: cut twice, then quiet: the server is asked for the whole time again.
func TestInstantLongWaitsComeBackAfterAnOutage(t *testing.T) {
	r, ws := instantRig(t)
	r.a.inst.cutMin, r.a.inst.fullAt = 20*time.Millisecond, time.Nanosecond
	ws.answer = func(n int, w http.ResponseWriter, _ *http.Request) {
		if n <= 2 {
			time.Sleep(40 * time.Millisecond)
			w.WriteHeader(504)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"check_jobs": false})
	}
	r.startInstant(t)
	r.a.configureInstant(instantOffer("t"))
	until(t, "long waits again", func() bool {
		ws.mu.Lock()
		defer ws.mu.Unlock()
		n := len(ws.queries)
		return n > 3 && strings.HasPrefix(ws.queries[2], "hold=10&") && strings.HasPrefix(ws.queries[n-1], "hold=50&")
	})
}

// hangingListener takes its first connections and gives them up during the TLS handshake.
type hangingListener struct {
	net.Listener
	hang atomic.Int32
}

func (l *hangingListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil || l.hang.Add(-1) < 0 {
			return c, err
		}
		time.Sleep(40 * time.Millisecond)
		c.Close()
	}
}

// A server that takes connections and then hangs, or drops packets, never had the request: that is a failure like any other, not a proxy with a short limit.
func TestInstantConnectionThatNeverStartsIsNotACut(t *testing.T) {
	r, ws := instantRig(t)
	r.a.inst.cutMin = 20 * time.Millisecond
	ts := httptest.NewUnstartedServer(r.s.ts.Config.Handler)
	front := &hangingListener{Listener: ts.Listener}
	front.hang.Store(3)
	ts.Listener = front
	ts.StartTLS()
	t.Cleanup(ts.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := api.New(api.Options{ServerURL: ts.URL, CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	r.a.mu.Lock()
	r.a.client = c
	r.a.mu.Unlock()
	r.startInstant(t)
	r.a.configureInstant(instantOffer("t"))
	until(t, "the first request that arrives", func() bool { return ws.count() >= 1 })
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if front.hang.Load() >= 0 || ws.queries[0] != "hold=50&after=0" {
		t.Errorf("asked for %s after an outage", ws.queries[0])
	}
}
