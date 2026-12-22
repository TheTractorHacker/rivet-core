//go:build !windows

// Command instantload holds many simulated agents against the instant job delivery service (scripts/rmm-instant-hub.php) and measures it: connecting, one signal, a
// signal to everybody, repeated signals, and the reconnect after the service was killed. A test tool, never a release artifact. The connections use the agent's own API
// client; the wait after an error follows the agent's rule (random within 20 s, doubling). See docs/rmm/INSTANT_JOBS.md "Measured".
//
//	instantload -url https://127.0.0.1:8443 -ca ca.pem -dir /tmp/shared -n 5000 -hub "php scripts/rmm-instant-hub.php --dir=/tmp/shared --listen=127.0.0.1:8471 --max-connections=6000"
package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"rivetit-agent/internal/api"
)

var (
	dir      = flag.String("dir", "", "directory shared with the service")
	base     = flag.String("url", "", "server URL")
	ca       = flag.String("ca", "", "CA file")
	n        = flag.Int("n", 1000, "simulated agents")
	hubCmd   = flag.String("hub", "", "command that runs the service")
	rampS    = flag.Float64("ramp", 10, "seconds over which the agents connect at first")
	accepted atomic.Int64 // requests answered 200
	failed   atomic.Int64
	refused  atomic.Int64
)

type agent struct {
	c      *api.Client
	ticket string
	last   atomic.Int64 // local receive time (ns) of the latest signal
	got    atomic.Int64
}

func mint(key string, dev int) string {
	now := time.Now().Unix()
	b := fmt.Sprintf("it1.%d.%d.%d", dev, now, now+7200)
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte("rivet-instant-ticket\n" + b))
	return b + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a *agent) run(ctx context.Context, start time.Duration) {
	time.Sleep(start)
	var after int64
	failures := 0
	for ctx.Err() == nil {
		ans, err := a.c.Instant(ctx, a.ticket, after, 50*time.Second)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			failed.Add(1)
			var ae *api.APIError
			if errors.As(err, &ae) && ae.Status >= 400 && ae.Status != 502 && ae.Status != 504 {
				refused.Add(1)
			}
			time.Sleep(time.Second + time.Duration(rand.Float64()*float64(20*time.Second<<min(failures, 5))))
			failures++
			continue
		}
		failures = 0
		accepted.Add(1)
		if ans.CheckJobs {
			after = max(after, ans.At)
			a.last.Store(time.Now().UnixNano())
			a.got.Add(1)
		}
		if ans.RetryS > 0 {
			time.Sleep(time.Duration(rand.Float64() * float64(ans.RetryS) * float64(time.Second)))
		}
	}
}

// connected sums the state files of the service.
func connected() (total, fresh int, memory int64) {
	fs, _ := filepath.Glob(filepath.Join(*dir, "status-*.json"))
	for _, f := range fs {
		var s struct {
			At, Connected int
			Memory        int64 `json:"memory_bytes"`
		}
		b, _ := os.ReadFile(f)
		if json.Unmarshal(b, &s) == nil && int64(s.At) >= time.Now().Unix()-7 {
			total += s.Connected
			fresh++
			memory += s.Memory
		}
	}
	return
}

func signal(ids []int) {
	socks, _ := filepath.Glob(filepath.Join(*dir, "signal-*.sock"))
	at := time.Now().UnixMilli()
	for _, p := range socks {
		c, err := net.Dial("unixgram", p)
		if err != nil {
			continue
		}
		for i := 0; i < len(ids); i += 500 {
			b, _ := json.Marshal(map[string]any{"jobs": ids[i:min(i+500, len(ids))], "at": at})
			if _, err := c.Write(b); err != nil {
				fmt.Println("signal:", err)
			}
		}
		c.Close()
	}
}

func startHub() *exec.Cmd {
	a := strings.Fields(*hubCmd)
	c := exec.Command(a[0], a[1:]...)
	c.Stderr = os.Stderr
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c.Start(); err != nil {
		fmt.Println("hub:", err)
		os.Exit(1)
	}
	return c
}

func waitConnected(want int, limit time.Duration) (time.Duration, int) {
	t0 := time.Now()
	for {
		have, _, _ := connected()
		if have >= want || time.Since(t0) > limit {
			return time.Since(t0), have
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func pct(v []float64, p float64) float64 { sort.Float64s(v); return v[int(p*float64(len(v)-1))] }

func main() {
	flag.Parse()
	hub := startHub()
	for i := 0; i < 50; i++ {
		if _, f, _ := connected(); f > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(time.Second)
	kb, err := os.ReadFile(filepath.Join(*dir, "key"))
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	key := strings.TrimSpace(string(kb))
	ctx, cancel := context.WithCancel(context.Background())
	agents := make([]*agent, *n)
	var wg sync.WaitGroup
	for i := range agents {
		c, err := api.New(api.Options{ServerURL: *base, CAFile: *ca, UserAgent: "instantload"})
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		agents[i] = &agent{c: c, ticket: mint(key, i+1)}
		wg.Add(1)
		go func(a *agent) { defer wg.Done(); a.run(ctx, time.Duration(rand.Float64()**rampS*float64(time.Second))) }(agents[i])
	}
	d, have := waitConnected(*n, 90*time.Second)
	_, shards, mem := connected()
	fmt.Printf("connected: %d of %d after %.1f s (ramp %.0f s), %d processes, %.1f MB PHP memory in all, %d errors, %d refused\n", have, *n, d.Seconds(), *rampS, shards, float64(mem)/1e6, failed.Load(), refused.Load())

	var lat []float64
	missed := 0
	for k := 0; k < 200; k++ {
		i := rand.IntN(*n)
		before, t0 := agents[i].got.Load(), time.Now()
		signal([]int{i + 1})
		for agents[i].got.Load() == before && time.Since(t0) < 5*time.Second {
			time.Sleep(200 * time.Microsecond)
		}
		if agents[i].got.Load() == before {
			missed++
			continue
		}
		lat = append(lat, float64(agents[i].last.Load()-t0.UnixNano())/1e6)
		time.Sleep(60 * time.Millisecond)
	}
	fmt.Printf("one signal, 200 times: median %.1f ms, 95th percentile %.1f ms, longest %.1f ms, %d not received within 5 s\n", pct(lat, .5), pct(lat, .95), pct(lat, 1), missed)

	b0 := agents[0].got.Load()
	for k := 0; k < 500; k++ {
		signal([]int{1})
	}
	time.Sleep(3 * time.Second)
	fmt.Printf("one device signalled 500 times in a row: its agent was answered %d times\n", agents[0].got.Load()-b0)

	all := make([]int, *n)
	was := make([]int64, *n)
	for i := range all {
		all[i], was[i] = i+1, agents[i].got.Load()
	}
	t0 := time.Now()
	signal(all)
	done := 0
	for done < *n*99/100 && time.Since(t0) < 5*time.Minute {
		time.Sleep(100 * time.Millisecond)
		done = 0
		for i, a := range agents {
			if a.got.Load() > was[i] {
				done++
			}
		}
	}
	fmt.Printf("signal to all: %d agents told after %.1f s (%.0f per second)\n", done, time.Since(t0).Seconds(), float64(done)/time.Since(t0).Seconds())

	e0 := failed.Load()
	_ = syscall.Kill(-hub.Process.Pid, syscall.SIGKILL)
	_ = hub.Wait()
	time.Sleep(3 * time.Second)
	hub = startHub()
	t0 = time.Now()
	time.Sleep(2 * time.Second)
	half, _ := waitConnected(*n/2, 3*time.Minute)
	full, have := waitConnected(*n*99/100, 3*time.Minute)
	fmt.Printf("killed for 3 s and started again: half connected %.0f s and 99%% (%d) %.0f s after the start, %d failed requests\n", 2+half.Seconds(), have, 2+half.Seconds()+full.Seconds(), failed.Load()-e0)

	_ = syscall.Kill(hub.Process.Pid, syscall.SIGTERM)
	_ = hub.Wait()
	cancel()
	wg.Wait()
}
