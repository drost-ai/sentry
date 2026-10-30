// Package cwtest is a TEST-ONLY CloudWatch Logs FilterLogEvents fixture:
// it verifies SigV4 requests made with its credentials, makes events
// visible only once their ingestion time has passed (late arrival),
// paginates with opaque tokens (including the empty pages the service
// returns while it searches streams), and injects throttling, repeats and
// access denial. It is not a model of CloudWatch's latency or limits.
package cwtest

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/sensor/cloudwatch"
)

// Creds are the fixture's only accepted credentials.
var Creds = cloudwatch.Credentials{AccessKeyID: "AKIDTESTFIXTURE", SecretAccessKey: "fixture-secret-not-a-real-key", SessionToken: "fixture-session"}

// Region is the fixture's region.
const Region = "us-west-2"

// Server is the fixture.
type Server struct {
	*httptest.Server
	Clock func() time.Time

	mu        sync.Mutex
	events    []cloudwatch.FilteredEvent
	throttle  int
	deny      bool
	emptyEach int
	repeat    map[string]int
	requests  []cloudwatch.FilterInput
	group     string
	denied    map[string]bool
}

// New starts a fixture serving one log group.
func New(group string, clock func() time.Time) *Server {
	s := &Server{Clock: clock, group: group, repeat: map[string]int{}, denied: map[string]bool{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// Put adds an event with its time and the time it becomes available.
func (s *Server) Put(stream, id string, at, available time.Time, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, cloudwatch.FilteredEvent{LogStreamName: stream, EventID: id, Timestamp: at.UnixMilli(), IngestionTime: available.UnixMilli(), Message: message})
}

// Throttle answers the next n requests with ThrottlingException.
func (s *Server) Throttle(n int) { s.mu.Lock(); s.throttle = n; s.mu.Unlock() }

// Deny answers every request with AccessDeniedException while on.
func (s *Server) Deny(on bool) { s.mu.Lock(); s.deny = on; s.mu.Unlock() }

// EmptyPages makes every page preceded by n empty pages with a token.
func (s *Server) EmptyPages(n int) { s.mu.Lock(); s.emptyEach = n; s.mu.Unlock() }

// DenyGroup answers requests for group with AccessDeniedException (a
// role scoped to other groups).
func (s *Server) DenyGroup(group string) { s.mu.Lock(); s.denied[group] = true; s.mu.Unlock() }

// Repeat makes the service return the event with this ID n extra times.
func (s *Server) Repeat(id string, n int) { s.mu.Lock(); s.repeat[id] = n; s.mu.Unlock() }

// Requests returns the requests served so far.
func (s *Server) Requests() []cloudwatch.FilterInput {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

type token struct {
	Start, End int64
	Offset     int
	Empty      int
}

func fail(w http.ResponseWriter, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"__type": "com.amazonaws.logs#" + typ, "message": msg})
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if r.Header.Get("X-Amz-Target") != cloudwatch.APIVersion+".FilterLogEvents" || r.Header.Get("Content-Type") != "application/x-amz-json-1.1" {
		fail(w, 400, "UnknownOperationException", "unexpected target or content type")
		return
	}
	if err := s.verify(r, body); err != nil {
		fail(w, 403, "InvalidSignatureException", err.Error())
		return
	}
	var in cloudwatch.FilterInput
	if err := json.Unmarshal(body, &in); err != nil {
		fail(w, 400, "SerializationException", err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, in)
	switch {
	case s.deny || s.denied[in.LogGroupName]:
		fail(w, 400, "AccessDeniedException", "not authorized to perform logs:FilterLogEvents on this log group")
		return
	case s.throttle > 0:
		s.throttle--
		fail(w, 400, "ThrottlingException", "Rate exceeded")
		return
	case in.LogGroupName != s.group:
		fail(w, 400, "ResourceNotFoundException", "The specified log group does not exist.")
		return
	}
	tok := token{Start: in.StartTime, End: in.EndTime}
	if in.NextToken != "" {
		raw, err := base64.StdEncoding.DecodeString(in.NextToken)
		if err != nil || json.Unmarshal(raw, &tok) != nil || tok.Start != in.StartTime || tok.End != in.EndTime {
			fail(w, 400, "InvalidParameterException", "The specified nextToken is invalid.")
			return
		}
	}
	now := s.Clock().UnixMilli()
	var match []cloudwatch.FilteredEvent
	for _, e := range s.events {
		if e.IngestionTime <= now && e.Timestamp >= in.StartTime && e.Timestamp <= in.EndTime && strings.HasPrefix(e.LogStreamName, in.LogStreamNamePrefix) {
			match = append(match, e)
			for i := 0; i < s.repeat[e.EventID]; i++ {
				match = append(match, e)
			}
		}
	}
	// Sorted by event time, then ingestion time, then ID.
	slices.SortStableFunc(match, func(a, b cloudwatch.FilteredEvent) int {
		return cmp.Or(cmp.Compare(a.Timestamp, b.Timestamp), cmp.Compare(a.IngestionTime, b.IngestionTime), strings.Compare(a.EventID, b.EventID))
	})
	out := cloudwatch.FilterOutput{Events: []cloudwatch.FilteredEvent{}}
	limit := in.Limit
	if limit <= 0 || limit > cloudwatch.MaxPageEvents {
		limit = cloudwatch.MaxPageEvents
	}
	if tok.Empty < s.emptyEach && tok.Offset < len(match) {
		tok.Empty++
	} else {
		tok.Empty = 0
		end := min(tok.Offset+limit, len(match))
		out.Events = match[tok.Offset:end]
		tok.Offset = end
	}
	if tok.Offset < len(match) {
		raw, _ := json.Marshal(tok)
		out.NextToken = base64.StdEncoding.EncodeToString(raw)
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	json.NewEncoder(w).Encode(out)
}

// verify recomputes the request's signature with the fixture credentials.
func (s *Server) verify(r *http.Request, body []byte) error {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential="+Creds.AccessKeyID+"/") {
		return fmt.Errorf("unknown credential")
	}
	if r.Header.Get("X-Amz-Security-Token") != Creds.SessionToken {
		return fmt.Errorf("missing session token")
	}
	at, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		return fmt.Errorf("bad X-Amz-Date")
	}
	check, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.RequestURI(), bytes.NewReader(body))
	check.Host = r.Host
	for k, vs := range r.Header {
		switch strings.ToLower(k) {
		case "authorization", "x-amz-date", "x-amz-security-token", "user-agent", "accept-encoding", "content-length":
		default:
			check.Header[k] = vs
		}
	}
	cloudwatch.Sign(check, body, Creds, Region, "logs", at)
	if check.Header.Get("Authorization") != auth {
		return fmt.Errorf("signature does not match")
	}
	return nil
}
