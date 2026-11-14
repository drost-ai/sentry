package capture

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"
)

// lateWriter answers before it reports the request write, as net/http's
// transport can: the report trails the write, and a server may answer first.
type lateWriter struct {
	report func(trace *httptrace.ClientTrace) // how and when the write is reported; nil: never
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
