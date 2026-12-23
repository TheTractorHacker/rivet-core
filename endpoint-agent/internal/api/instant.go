package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"sync/atomic"
	"time"
)

// FeatureInstant is the capability and the offered feature of instant job delivery (docs/rmm/INSTANT_JOBS.md).
const FeatureInstant = "instant:jobs"

// InstantOffer is the "instant" member of a check-in response.
type InstantOffer struct {
	Ticket string `json:"ticket"`
	HoldS  int64  `json:"hold_s"`
}

// InstantAnswer is what the waiting request ended with. The only thing the server can say is "check for jobs now".
type InstantAnswer struct {
	CheckJobs bool  `json:"check_jobs"`
	At        int64 `json:"at"`      // when it was signalled (opaque; sent back as `after`, so a signal is not delivered twice)
	RetryS    int64 `json:"retry_s"` // the service is stopping: come back at a random moment within this many seconds
}

// instantBodyMax bounds the answer: a few dozen bytes are expected, anything large is not from this service.
const instantBodyMax = 4096

// Instant asks the instant delivery service to answer when a job is waiting; it returns after at most hold plus a margin. It authenticates with the
// ticket only: the device token is never sent to this endpoint. The TLS settings (CA, pin, proxy) are those of every other request.
func (c *Client) Instant(ctx context.Context, ticket string, after int64, hold time.Duration) (*InstantAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, hold+20*time.Second)
	defer cancel()
	u := c.endpoint("agent_instant") + "?hold=" + strconv.Itoa(int(hold/time.Second)) + "&after=" + strconv.FormatInt(after, 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+ticket)
	if c.opt.UserAgent != "" {
		req.Header.Set("User-Agent", c.opt.UserAgent)
	}
	// Only a request that was sent can have been cut while it waited; one that never got through (dial, TLS, proxy CONNECT) says nothing about how long a wait may be.
	var sent atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(i httptrace.WroteRequestInfo) { sent.Store(i.Err == nil) }}))
	resp, err := c.waitClient().Do(req)
	if err != nil {
		return nil, &APIError{Err: err, Sent: sent.Load()}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, instantBodyMax+1))
	if err != nil {
		return nil, &APIError{Err: err, Sent: true}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, c.errorFrom(resp, data)
	}
	var out struct {
		CheckJobs *bool `json:"check_jobs"`
		InstantAnswer
	}
	if len(data) > instantBodyMax || json.Unmarshal(data, &out) != nil || out.CheckJobs == nil {
		// a login page of a proxy, or a web server that answers every path
		return nil, &APIError{Status: http.StatusNotFound, Code: "not_instant", Message: "the answer is not from the instant delivery service", Err: errors.New("unexpected body")}
	}
	out.InstantAnswer.CheckJobs = *out.CheckJobs
	return &out.InstantAnswer, nil
}

// waitClient is the API transport without its limit on how long the answer may take to begin (the wait IS the point), with its own connection.
func (c *Client) waitClient() *http.Client {
	c.waitOnce.Do(func() {
		hc := *c.hc
		if tr, ok := c.hc.Transport.(*http.Transport); ok {
			t := tr.Clone()
			t.ResponseHeaderTimeout = 0
			t.MaxIdleConns = 1
			t.MaxConnsPerHost = 1
			t.IdleConnTimeout = 5 * time.Second // the next request follows at once or not for a while
			hc.Transport = t
		}
		hc.Timeout = 0 // the request context bounds it
		c.wait = &hc
	})
	return c.wait
}

// CloseWait drops the idle connection of the waiting request.
func (c *Client) CloseWait() { c.waitClient().CloseIdleConnections() }
