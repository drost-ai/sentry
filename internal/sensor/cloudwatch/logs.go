package cloudwatch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"
)

// APIVersion is the pinned CloudWatch Logs API (JSON 1.1 protocol).
const APIVersion = "Logs_20140328"

// MaxPageEvents is the API's per-page event limit.
const MaxPageEvents = 10000

// FilterInput is a FilterLogEvents request (only the fields the reader
// uses).
type FilterInput struct {
	LogGroupName        string `json:"logGroupName"`
	LogStreamNamePrefix string `json:"logStreamNamePrefix,omitempty"`
	StartTime           int64  `json:"startTime"`
	EndTime             int64  `json:"endTime"`
	NextToken           string `json:"nextToken,omitempty"`
	Limit               int    `json:"limit,omitempty"`
}

// FilteredEvent is one log event as FilterLogEvents returns it; times are
// milliseconds since the epoch.
type FilteredEvent struct {
	LogStreamName string `json:"logStreamName"`
	Timestamp     int64  `json:"timestamp"`
	Message       string `json:"message"`
	IngestionTime int64  `json:"ingestionTime"`
	EventID       string `json:"eventId"`
}

// FilterOutput is one FilterLogEvents page.
type FilterOutput struct {
	Events    []FilteredEvent `json:"events"`
	NextToken string          `json:"nextToken,omitempty"`
}

// APIError is an error response of the service.
type APIError struct {
	Status  int
	Type    string
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("cloudwatch logs: %d %s: %s", e.Status, e.Type, e.Message)
}

// Retryable reports whether the request may succeed when repeated.
func (e *APIError) Retryable() bool {
	switch e.Type {
	case "ThrottlingException", "LimitExceededException", "ServiceUnavailableException", "RequestTimeout", "RequestTimeoutException", "InternalFailure":
		return true
	}
	return e.Status >= 500 || e.Status == http.StatusTooManyRequests
}

// ParseError decodes an error response body (the JSON protocol's __type
// may carry a namespace prefix).
func ParseError(status int, body []byte) *APIError {
	var e struct {
		Type     string `json:"__type"`
		Message  string `json:"message"`
		MessageU string `json:"Message"`
	}
	json.Unmarshal(body, &e)
	t := e.Type
	if i := strings.LastIndexByte(t, '#'); i >= 0 {
		t = t[i+1:]
	}
	msg := e.Message
	if msg == "" {
		msg = e.MessageU
	}
	if t == "" {
		t = http.StatusText(status)
	}
	return &APIError{Status: status, Type: bound(t, 128), Message: bound(msg, 256)}
}

// ParseFilterOutput decodes a successful FilterLogEvents body.
func ParseFilterOutput(body []byte) (*FilterOutput, error) {
	var out FilterOutput
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("cloudwatch logs response: %w", err)
	}
	for i, e := range out.Events {
		if e.EventID == "" || e.Timestamp <= 0 || e.IngestionTime <= 0 {
			return nil, fmt.Errorf("cloudwatch logs response: event %d lacks an ID or times", i)
		}
	}
	return &out, nil
}

// ErrNotAdmitted marks a request the caller's transport refused before
// sending it (a provider run's authorization meter): it is never retried.
var ErrNotAdmitted = errors.New("request not admitted")

// Client calls CloudWatch Logs for one region.
type Client struct {
	Region string
	// Endpoint overrides https://logs.<region>.amazonaws.com/ (a VPC or FIPS
	// endpoint; the test fixture).
	Endpoint string
	Creds    Provider
	HTTP     *http.Client
	Clock    func() time.Time
	// RequestsPerSecond is the request budget (every attempt counts,
	// retries included); at most one request may wait ahead of it.
	RequestsPerSecond float64
	// MaxAttempts bounds attempts per call (default 6).
	MaxAttempts int
	// Sleep waits (tests replace it).
	Sleep func(ctx context.Context, d time.Duration) error

	mu      sync.Mutex
	next    time.Time
	stats   Stats
	backoff func(attempt int) time.Duration
}

// Stats count the client's requests since it was created.
type Stats struct {
	Requests, Throttled, Retried, Failed int64
}

// Stats returns the counters.
func (c *Client) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

func (c *Client) now() time.Time {
	if c.Clock != nil {
		return c.Clock()
	}
	return time.Now()
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) endpoint() string {
	if c.Endpoint != "" {
		return c.Endpoint
	}
	if strings.HasPrefix(c.Region, "cn-") {
		return "https://logs." + c.Region + ".amazonaws.com.cn/"
	}
	return "https://logs." + c.Region + ".amazonaws.com/"
}

// pace waits for the next request slot of the budget.
func (c *Client) pace(ctx context.Context) error {
	if c.RequestsPerSecond <= 0 {
		return nil
	}
	gap := time.Duration(float64(time.Second) / c.RequestsPerSecond)
	c.mu.Lock()
	now := c.now()
	at := c.next
	if at.Before(now) {
		at = now
	}
	c.next = at.Add(gap)
	c.mu.Unlock()
	if d := at.Sub(now); d > 0 {
		return c.sleep(ctx, d)
	}
	return nil
}

// FilterLogEvents calls the API, retrying throttled and transient failures
// with capped exponential backoff and full jitter within the budget.
func (c *Client) FilterLogEvents(ctx context.Context, in FilterInput) (*FilterOutput, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	attempts := c.MaxAttempts
	if attempts <= 0 {
		attempts = 6
	}
	var last error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			c.mu.Lock()
			c.stats.Retried++
			c.mu.Unlock()
			if err := c.sleep(ctx, c.delay(attempt)); err != nil {
				return nil, err
			}
		}
		if err := c.pace(ctx); err != nil {
			return nil, err
		}
		out, err := c.call(ctx, body)
		if err == nil {
			return out, nil
		}
		if errors.Is(err, ErrNotAdmitted) {
			return nil, err
		}
		last = err
		var ae *APIError
		if errors.As(err, &ae) {
			if !ae.Retryable() {
				break
			}
			if ae.Type == "ThrottlingException" || ae.Type == "LimitExceededException" || ae.Status == http.StatusTooManyRequests {
				c.mu.Lock()
				c.stats.Throttled++
				c.mu.Unlock()
			}
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	c.mu.Lock()
	c.stats.Failed++
	c.mu.Unlock()
	return nil, last
}

// delay is the backoff before an attempt: full jitter over 200 ms * 2^n,
// capped at 20 s.
func (c *Client) delay(attempt int) time.Duration {
	if c.backoff != nil {
		return c.backoff(attempt)
	}
	ceiling := 200 * time.Millisecond << min(attempt, 7)
	if ceiling > 20*time.Second {
		ceiling = 20 * time.Second
	}
	return time.Duration(rand.Int64N(int64(ceiling))) + time.Millisecond
}

func (c *Client) call(ctx context.Context, body []byte) (*FilterOutput, error) {
	creds, err := c.Creds.Retrieve(ctx)
	if err != nil {
		return nil, fmt.Errorf("credentials: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.endpoint(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", APIVersion+".FilterLogEvents")
	Sign(req, body, creds, c.Region, "logs", c.now())
	c.mu.Lock()
	c.stats.Requests++
	c.mu.Unlock()
	resp, err := client(c.HTTP).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// A page is at most 1 MB of messages plus framing.
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, ParseError(resp.StatusCode, data)
	}
	return ParseFilterOutput(data)
}
