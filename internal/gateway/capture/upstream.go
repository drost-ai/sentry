package capture

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Reserved request headers the gateway sets toward the upstream, always
// overwriting any client value (the client's value is kept as a claim).
const (
	RequestIDHeader      = "Sentry-Request-Id"
	AttemptHeader        = "Sentry-Attempt"
	IngressReceiptHeader = "Sentry-Ingress-Receipt"
)

// requestIDClaimHeaders are client-supplied correlation IDs, recorded as
// claims and never used to attach evidence.
var requestIDClaimHeaders = []string{RequestIDHeader, "X-Request-Id", "X-Correlation-Id", "Request-Id"}

// EndpointSource provides the current immutable endpoint snapshot.
type EndpointSource interface {
	Current() *contract.EndpointSnapshot
}

// UpstreamTransport forwards to the upstream and records every observed
// attempt. With an endpoint snapshot it selects endpoints in rotation and
// moves to the next one only when the previous attempt failed to dial (no
// request byte written), up to MaxAttempts; a request whose bytes were
// written is never replayed. Retries the standard transport makes on its
// own (a reused idle connection that failed) are observed through
// connection tracing and recorded as separate attempts.
type UpstreamTransport struct {
	Base        http.RoundTripper
	Endpoints   EndpointSource
	MaxAttempts int
	Receipts    *ReceiptVerifier
	Target      string
	rr          *atomic.Uint64
}

// NewUpstreamTransport builds the transport.
func NewUpstreamTransport(base http.RoundTripper, eps EndpointSource, maxAttempts int, receipts *ReceiptVerifier, target string) UpstreamTransport {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	return UpstreamTransport{Base: base, Endpoints: eps, MaxAttempts: maxAttempts, Receipts: receipts, Target: target, rr: &atomic.Uint64{}}
}

type candidate struct {
	ep       *contract.Endpoint
	revision int
	stale    bool
}

func (t UpstreamTransport) candidates(r *http.Request) []candidate {
	if t.Endpoints == nil {
		return []candidate{{}}
	}
	snap := t.Endpoints.Current()
	var ready []candidate
	stale := snap.MaxAgeSec > 0 && time.Since(snap.GeneratedAt) > time.Duration(snap.MaxAgeSec)*time.Second
	for i := range snap.Endpoints {
		if snap.Endpoints[i].Ready {
			ready = append(ready, candidate{ep: &snap.Endpoints[i], revision: snap.Revision, stale: stale})
		}
	}
	if t.rr != nil && len(ready) > 1 {
		start := int(t.rr.Add(1) % uint64(len(ready)))
		ready = append(ready[start:], ready[:start]...)
	}
	return ready
}

// attemptTrace observes one RoundTrip call, which may contain hidden
// transport retries (several GetConn/GotConn rounds).
type attemptTrace struct {
	mu           sync.Mutex
	base         contract.AttemptRecord
	attempts     []contract.AttemptRecord
	next         int
	startedWrite bool
	// wrote is closed the first time the client reports the outcome of
	// writing a request (successfully or not).
	wrote     chan struct{}
	wroteOnce sync.Once
}

// writeSettle bounds how long finishing a transaction's record waits for the
// client to report the outcome of a request write it had not reported when
// the response arrived. The report follows the write by microseconds; the
// record is finished after the client has its response, so the wait is not
// on the request's path.
const writeSettle = 50 * time.Millisecond

// pendingWrite is an attempt that was answered before the client reported
// whether its request had been written.
type pendingWrite struct {
	trace   *attemptTrace
	attempt int
}

// written reports what the client has said about writing attempt's request.
func (a *attemptTrace) written(attempt int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.attempts {
		if a.attempts[i].Attempt == attempt {
			return a.attempts[i].RequestWritten
		}
	}
	return false
}

func (a *attemptTrace) current() *contract.AttemptRecord {
	if len(a.attempts) == 0 {
		a.open()
	}
	return &a.attempts[len(a.attempts)-1]
}

func (a *attemptTrace) open() {
	rec := a.base
	rec.Attempt, rec.StartedAt = a.next, time.Now().UTC()
	a.next++
	a.attempts = append(a.attempts, rec)
}

func (a *attemptTrace) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GetConn: func(string) {
			a.mu.Lock()
			defer a.mu.Unlock()
			if len(a.attempts) > 0 {
				// A second connection inside one RoundTrip is the transport
				// retrying on its own.
				prev := &a.attempts[len(a.attempts)-1]
				if prev.RetryReason == "" {
					prev.RetryReason = "transport_retry"
				}
				a.open()
				return
			}
			a.open()
		},
		ConnectDone: func(_, addr string, err error) {
			a.mu.Lock()
			defer a.mu.Unlock()
			cur := a.current()
			if err != nil {
				cur.Connection, cur.Error = contract.AttemptDialFailed, dialClass(err)
			}
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				return
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			cur := a.current()
			cur.Connection, cur.Error = contract.AttemptTLSFailed, truncate(err.Error(), 200)
		},
		GotConn: func(info httptrace.GotConnInfo) {
			a.mu.Lock()
			defer a.mu.Unlock()
			cur := a.current()
			cur.Connection = contract.AttemptDialed
			if info.Reused {
				cur.Connection = contract.AttemptReused
			}
			cur.Error = ""
			if info.Conn != nil {
				cur.RemoteAddress = info.Conn.RemoteAddr().String()
			}
		},
		WroteHeaders: func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.startedWrite = true
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			a.mu.Lock()
			defer a.mu.Unlock()
			cur := a.current()
			cur.RequestWritten = info.Err == nil || cur.RequestWritten
			a.startedWrite = a.startedWrite || cur.RequestWritten
			if a.wrote != nil {
				a.wroteOnce.Do(func() { close(a.wrote) })
			}
		},
	}
}

func (a *attemptTrace) result() ([]contract.AttemptRecord, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.current()
	return append([]contract.AttemptRecord(nil), a.attempts...), a.startedWrite
}

// RoundTrip performs the attempts.
func (t UpstreamTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	st, _ := r.Context().Value(txKey).(*txState)
	requestID := r.Header.Get(RequestIDHeader)
	cands := t.candidates(r)
	if len(cands) == 0 {
		return nil, errors.New("no ready endpoint in the endpoint snapshot")
	}
	var lastErr error
	attemptNo := 1
	if st != nil {
		attemptNo = st.nextAttempt()
	}
	for i, c := range cands {
		if i >= t.MaxAttempts {
			break
		}
		at := &attemptTrace{next: attemptNo, base: contract.AttemptRecord{Address: r.URL.Host}, wrote: make(chan struct{})}
		out := r
		if c.ep != nil {
			out = r.Clone(r.Context())
			out.Body = r.Body
			out.URL.Host = c.ep.Address
			at.base.Address, at.base.EndpointID, at.base.SnapshotRevision = c.ep.Address, c.ep.ID, c.revision
			at.base.Assertions = c.ep.Assertions
			at.base.SnapshotStale = c.stale
		}
		out.Header.Set(AttemptHeader, strconv.Itoa(attemptNo))
		out = out.WithContext(httptrace.WithClientTrace(out.Context(), at.trace()))
		if st != nil {
			st.mu.Lock()
			st.attempted, st.address = true, at.base.Address
			st.mu.Unlock()
		}
		resp, err := t.Base.RoundTrip(out)
		records, startedWrite := at.result()
		for i := range records {
			if records[i].Connection == "" {
				records[i].Connection = contract.AttemptNotConnected
			}
		}
		last := &records[len(records)-1]
		if err == nil {
			last.ResponseStatus = resp.StatusCode
			if t.Receipts != nil {
				last.IngressReceipt = t.Receipts.Verify(t.Target, requestID, last.Attempt, resp.Header)
				if resp.Header.Get(IngressReceiptHeader) != "" {
					resp.Header.Del(IngressReceiptHeader)
					if st != nil {
						st.addRespMod("removed_ingress_receipt")
					}
				}
			}
			if st != nil {
				st.addAttempts(records)
				if !last.RequestWritten {
					// The application answered before the client reported
					// the write (the report trails the write, and a server
					// may answer first). What the record says is settled
					// when the record is finished, not guessed now.
					st.mu.Lock()
					st.pendingWrites = append(st.pendingWrites, pendingWrite{trace: at, attempt: last.Attempt})
					st.mu.Unlock()
				}
			}
			return resp, nil
		}
		if last.Error == "" {
			last.Error = truncate(err.Error(), 200)
		}
		lastErr = err
		// A standard transport can make multiple connection attempts in
		// one call. Count them even without an evidence transaction, and
		// never replay a request we saw start writing on any of them.
		attemptNo = last.Attempt + 1
		retry := !startedWrite && last.Connection == contract.AttemptDialFailed && last.Attempt < 16 &&
			i+1 < len(cands) && i+1 < t.MaxAttempts && r.Context().Err() == nil
		if retry {
			last.RetryReason = "dial_failed"
		}
		if st != nil {
			st.addAttempts(records)
		}
		if !retry {
			return nil, err
		}
	}
	return nil, lastErr
}

func dialClass(err error) string {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "dial_timeout"
	}
	return truncate(err.Error(), 200)
}

func (st *txState) nextAttempt() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.attempts + 1
}

func (st *txState) addAttempts(recs []contract.AttemptRecord) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, r := range recs {
		if len(st.attemptLog) < 16 {
			st.attemptLog = append(st.attemptLog, r)
		}
		if r.Attempt > st.attempts {
			st.attempts = r.Attempt
		}
	}
}

func (st *txState) addRespMod(m string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, x := range st.respMods {
		if x == m {
			return
		}
	}
	st.respMods = append(st.respMods, m)
}

// ReceiptVerifier authenticates retained-ingress attempt receipts:
//
//	Sentry-Ingress-Receipt: v1;id=<id>;backend=<name>;pod_uid=<uid>;ts=<unix>;mac=<hex>
//
// with the MAC (HMAC-SHA-256 under a secret shared by the gateway and the
// ingress) over target, request ID, attempt, receipt ID, backend, pod UID
// and timestamp. A receipt is an authenticated assertion of the ingress,
// never an observation that the backend processed the request.
type ReceiptVerifier struct {
	secret   []byte
	required bool
	now      func() time.Time
	mu       sync.Mutex
	seen     map[string]time.Time
}

// NewReceiptVerifier creates a verifier. When required, a missing receipt
// is recorded as missing; otherwise as not_expected.
func NewReceiptVerifier(secret []byte, required bool) *ReceiptVerifier {
	return &ReceiptVerifier{secret: secret, required: required, now: time.Now, seen: map[string]time.Time{}}
}

// receiptFields are the fields a receipt carries.
var receiptFields = map[string]bool{"id": true, "backend": true, "pod_uid": true, "ts": true, "mac": true}

// ReceiptMaxAge bounds a receipt's timestamp skew.
const ReceiptMaxAge = 60 * time.Second

// ReceiptMAC computes a receipt MAC (the ingress fixture uses the same).
func ReceiptMAC(secret []byte, target, requestID string, attempt int, id, backend, podUID string, ts int64) string {
	m := hmac.New(sha256.New, secret)
	for _, part := range []string{"drost.sentry.ingress-receipt.v1", target, requestID, strconv.Itoa(attempt), id, backend, podUID, strconv.FormatInt(ts, 10)} {
		fmt.Fprintf(m, "%d:%s", len(part), part)
	}
	return hex.EncodeToString(m.Sum(nil))
}

// Verify checks the receipt in h for this request attempt.
func (v *ReceiptVerifier) Verify(target, requestID string, attempt int, h http.Header) *contract.IngressReceipt {
	values := h.Values(IngressReceiptHeader)
	if len(values) == 0 {
		if v.required {
			return &contract.IngressReceipt{State: contract.ReceiptMissing}
		}
		return &contract.IngressReceipt{State: contract.ReceiptNotExpected}
	}
	if len(values) > 1 {
		return &contract.IngressReceipt{State: contract.ReceiptInvalid, Reason: "multiple_receipts"}
	}
	fields := map[string]string{}
	parts := strings.Split(values[0], ";")
	if len(parts) == 0 || parts[0] != "v1" || len(values[0]) > 512 {
		return &contract.IngressReceipt{State: contract.ReceiptInvalid, Reason: "malformed"}
	}
	for _, p := range parts[1:] {
		// Exactly the authenticated fields, each once: an unknown, empty
		// or repeated key is not covered by the MAC and is refused.
		k, val, ok := strings.Cut(p, "=")
		if _, dup := fields[k]; !ok || dup || !receiptFields[k] {
			return &contract.IngressReceipt{State: contract.ReceiptInvalid, Reason: "malformed"}
		}
		fields[k] = val
	}
	ts, err := strconv.ParseInt(fields["ts"], 10, 64)
	if err != nil || fields["id"] == "" || len(fields["id"]) > 64 || fields["backend"] == "" || len(fields["backend"]) > 128 || len(fields["pod_uid"]) > 128 {
		return &contract.IngressReceipt{State: contract.ReceiptInvalid, Reason: "malformed"}
	}
	want := ReceiptMAC(v.secret, target, requestID, attempt, fields["id"], fields["backend"], fields["pod_uid"], ts)
	if !hmac.Equal([]byte(want), []byte(fields["mac"])) {
		// A forged receipt, or one minted for another target, request or
		// attempt (a replay across requests).
		return &contract.IngressReceipt{State: contract.ReceiptInvalid, Reason: "authentication_failed"}
	}
	now := v.now()
	at := time.Unix(ts, 0)
	if now.Sub(at) > ReceiptMaxAge || at.Sub(now) > ReceiptMaxAge {
		return &contract.IngressReceipt{State: contract.ReceiptInvalid, Reason: "stale"}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for id, t := range v.seen {
		if now.Sub(t) > 2*ReceiptMaxAge {
			delete(v.seen, id)
		}
	}
	if _, dup := v.seen[fields["id"]]; dup {
		return &contract.IngressReceipt{State: contract.ReceiptReplayed, ReceiptID: fields["id"]}
	}
	v.seen[fields["id"]] = now
	r := &contract.IngressReceipt{State: contract.ReceiptVerified, ReceiptID: fields["id"], Backend: fields["backend"]}
	if fields["pod_uid"] != "" {
		r.Assertions = map[string]string{"pod_uid": fields["pod_uid"]}
	}
	return r
}

// settleWrites waits, within writeSettle, for the client to report the write
// of each attempt that was answered first, and records a completed write. A
// request the client never finished writing (the application answered while
// the body was still being sent) stays recorded as not written.
func (st *txState) settleWrites() {
	st.mu.Lock()
	pending := st.pendingWrites
	st.pendingWrites = nil
	st.mu.Unlock()
	if len(pending) == 0 {
		return
	}
	deadline := time.Now().Add(writeSettle)
	for _, p := range pending {
		wait := time.NewTimer(max(0, time.Until(deadline)))
		select {
		case <-p.trace.wrote:
		case <-wait.C:
		}
		wait.Stop()
		if !p.trace.written(p.attempt) {
			continue
		}
		st.mu.Lock()
		for i := range st.attemptLog {
			if st.attemptLog[i].Attempt == p.attempt {
				st.attemptLog[i].RequestWritten = true
			}
		}
		st.mu.Unlock()
	}
}
