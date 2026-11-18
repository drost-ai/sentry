package capture

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// lateWriter answers before it reports the request write, as net/http's
// transport can: the report trails the write, and a server may answer first.
type lateWriter struct {
	report func(trace *httptrace.ClientTrace) // how and when the write is reported; nil: never
}

type retrySnapshot contract.EndpointSnapshot

func (s *retrySnapshot) Current() *contract.EndpointSnapshot { return (*contract.EndpointSnapshot)(s) }

type retryTransport func(*http.Request) (*http.Response, error)

func (f retryTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestEndpointFailoverAccountsForHiddenTransportAttempts(t *testing.T) {
	for _, capture := range []bool{false, true} {
		mode := "observing"
		if capture {
			mode = "capture"
		}
		t.Run(mode, func(t *testing.T) {
			for _, wroteHeaders := range []bool{false, true} {
				name := "nothing written"
				if wroteHeaders {
					name = "earlier headers written"
				}
				t.Run(name, func(t *testing.T) {
					ctx := t.Context()
					if capture {
						ctx = context.WithValue(ctx, txKey, &txState{})
					}
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://app.internal/items", nil)
					if err != nil {
						t.Fatal(err)
					}
					endpoints := &retrySnapshot{Endpoints: []contract.Endpoint{
						{Address: "second.internal:80", Ready: true}, {Address: "first.internal:80", Ready: true},
					}}
					var attempts []string
					tr := NewUpstreamTransport(retryTransport(func(req *http.Request) (*http.Response, error) {
						attempts = append(attempts, req.Header.Get(AttemptHeader))
						trace := httptrace.ContextClientTrace(req.Context())
						trace.GetConn(req.URL.Host)
						if req.URL.Host == "first.internal:80" {
							trace.GotConn(httptrace.GotConnInfo{Reused: true})
							if wroteHeaders && trace.WroteHeaders != nil {
								trace.WroteHeaders()
							}
							trace.WroteRequest(httptrace.WroteRequestInfo{Err: io.ErrClosedPipe})
							trace.GetConn(req.URL.Host)
							trace.ConnectDone("tcp", req.URL.Host, syscall.ECONNREFUSED)
							return nil, syscall.ECONNREFUSED
						}
						trace.GotConn(httptrace.GotConnInfo{})
						trace.WroteRequest(httptrace.WroteRequestInfo{})
						return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: req}, nil
					}), endpoints, 2, nil, "demo-web")
					resp, err := tr.RoundTrip(req)
					if wroteHeaders {
						if !errors.Is(err, syscall.ECONNREFUSED) || strings.Join(attempts, ",") != "1" {
							t.Fatalf("earlier write allowed endpoint replay: attempts %v, err %v", attempts, err)
						}
						return
					}
					if err != nil || resp.StatusCode != 200 || strings.Join(attempts, ",") != "1,3" {
						t.Fatalf("next endpoint ignored the hidden attempt: attempts %v, err %v", attempts, err)
					}
				})
			}
		})
	}
}

func (l lateWriter) RoundTrip(r *http.Request) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(r.Context())
	trace.GotConn(httptrace.GotConnInfo{})
	if l.report != nil {
		go l.report(trace)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
}

// An exchange's record must not say its request was not written when it was:
// that field is what tells a reader whether the application can have seen
// the request. The client's report of the write can arrive after the
// response; the record is settled when it is finished.
func TestAnsweredAttemptSettlesWhetherItsRequestWasWritten(t *testing.T) {
	for _, c := range []struct {
		name   string
		report func(*httptrace.ClientTrace)
		want   bool
		within time.Duration
	}{
		{"reported just after the response", func(tr *httptrace.ClientTrace) {
			time.Sleep(5 * time.Millisecond)
			tr.WroteRequest(httptrace.WroteRequestInfo{})
		}, true, writeSettle},
		{"the write failed after the response", func(tr *httptrace.ClientTrace) {
			time.Sleep(5 * time.Millisecond)
			tr.WroteRequest(httptrace.WroteRequestInfo{Err: errors.New("body upload interrupted")})
		}, false, writeSettle},
		{"never reported", nil, false, 4 * writeSettle},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := &txState{}
			req, err := http.NewRequestWithContext(context.WithValue(context.Background(), txKey, st), "POST", "http://app.internal/items", strings.NewReader("body"))
			if err != nil {
				t.Fatal(err)
			}
			tr := NewUpstreamTransport(lateWriter{report: c.report}, nil, 1, nil, "demo-web")
			if _, err := tr.RoundTrip(req); err != nil {
				t.Fatal(err)
			}
			st.mu.Lock()
			early, pending := len(st.attemptLog) == 1 && st.attemptLog[0].RequestWritten, len(st.pendingWrites)
			st.mu.Unlock()
			if early || pending != 1 {
				t.Fatalf("fixture: written at the response %v, pending writes %d", early, pending)
			}
			started := time.Now()
			st.settleWrites()
			if took := time.Since(started); took > c.within {
				t.Fatalf("settling took %s", took)
			}
			st.mu.Lock()
			defer st.mu.Unlock()
			if len(st.attemptLog) != 1 || st.attemptLog[0].RequestWritten != c.want || st.attemptLog[0].ResponseStatus != 200 {
				t.Fatalf("attempt record %+v, want request_written %v", st.attemptLog, c.want)
			}
		})
	}
}
