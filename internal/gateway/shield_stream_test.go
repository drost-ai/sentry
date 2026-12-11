package gateway_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gatewayconfig"
	"github.com/drost-ai/sentry/internal/testenv"
)

const (
	streamBoundary = "XbX"
	streamType     = "multipart/form-data; boundary=" + streamBoundary
	streamAttack   = "x' OR 1=1--"
)

// arrived is what the upstream had of one request when its body ended.
type arrived struct {
	bytes    int
	sha      string
	whole    bool // the body ended as its length said it would
	attacked bool // the attack string was in what arrived
}

// uploads is an upstream that reads every body to its end and remembers
// what arrived, by the request's marker.
type uploads struct {
	mu   sync.Mutex
	seen map[string]arrived
}

func (u *uploads) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	sum := sha256.Sum256(data)
	u.mu.Lock()
	u.seen[r.Header.Get("X-Fixture-Marker")] = arrived{bytes: len(data), sha: hex.EncodeToString(sum[:]), whole: err == nil, attacked: bytes.Contains(data, []byte(streamAttack))}
	u.mu.Unlock()
	if err != nil {
		return // a request that never completed is not answered
	}
	w.WriteHeader(http.StatusOK)
}

func (u *uploads) of(marker string) (arrived, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	got, ok := u.seen[marker]
	return got, ok
}

// streamUpload is a multipart body: notes before a file of n bytes, and
// notes after it.
func streamUpload(n int, before, after []string) []byte {
	var b bytes.Buffer
	note := func(v string) {
		b.WriteString("--" + streamBoundary + "\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + v + "\r\n")
	}
	for _, v := range before {
		note(v)
	}
	b.WriteString("--" + streamBoundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n")
	junk := make([]byte, n)
	rng := rand.New(rand.NewSource(int64(n)))
	for i := range junk {
		junk[i] = byte(rng.Intn(256))
	}
	b.Write(bytes.ReplaceAll(junk, []byte("--"+streamBoundary), []byte("__"+streamBoundary)))
	b.WriteString("\r\n")
	for _, v := range after {
		note(v)
	}
	b.WriteString("--" + streamBoundary + "--\r\n")
	return b.Bytes()
}

type sent struct {
	status   int
	origin   string
	decision string
	err      error
}

func sendUpload(env *testenv.Env, path, marker string, body []byte, chunked bool) sent {
	var reader io.Reader = bytes.NewReader(body)
	if chunked {
		reader = unsized{reader}
	}
	req, err := http.NewRequest("POST", env.GatewayURL()+path, reader)
	if err != nil {
		return sent{err: err}
	}
	req.Header.Set("Content-Type", streamType)
	req.Header.Set("X-Fixture-Marker", marker)
	// A connection of its own: one on which a request was denied before its body was read is not used again.
	resp, err := (&http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return sent{err: err}
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return sent{status: resp.StatusCode, origin: resp.Header.Get("Sentry-Origin"), decision: resp.Header.Get("Sentry-Decision")}
}

func noteClause(onIndeterminate string) *contract.BodyClause {
	return &contract.BodyClause{Representation: contract.RepresentationPayloadBytes, MaxInspectBytes: 64 << 10, OnIndeterminate: onIndeterminate,
		Multipart: []contract.MultipartCondition{{Name: "note", Op: "not_regex", Value: `[A-Za-z0-9 .,-]{0,80}`}}}
}

// A patch that holds a field of an upload to a shape is decided on that
// field, whatever the size of the file beside it. The inspection limit used
// to decide instead: a clause that fails closed denied every upload longer
// than it, and one that did not was passed by putting the field behind a
// large file.
func TestAFieldOfALargeUploadIsDecidedWhereverItIs(t *testing.T) {
	for _, mode := range []string{gatewayconfig.CaptureModeHitOnly, gatewayconfig.CaptureModeFull} {
		t.Run(mode, func(t *testing.T) {
			up := &uploads{seen: map[string]arrived{}}
			sh := shieldedTargetWith(t, mode, up)
			env := sh.env
			sh.install("note", "/api/upload", noteClause(contract.BodyIndeterminateDeny))
			const size = 400 << 10
			recorded := env.Gateway.Capture.Stats.Captured.Load()

			// A legitimate upload several times the inspection limit, its note after the file.
			for i, chunked := range []bool{false, true} {
				marker := fmt.Sprintf("benign-%d", i)
				body := streamUpload(size, []string{"First note."}, []string{"Thanks, all good."})
				sum := sha256.Sum256(body)
				if got := sendUpload(env, "/api/upload", marker, body, chunked); got.err != nil || got.status != http.StatusOK || got.origin != "" {
					t.Fatalf("a large legitimate upload (chunked %v): %+v", chunked, got)
				}
				// The application has it whole, byte for byte.
				if got, _ := up.of(marker); !got.whole || got.bytes != len(body) || got.sha != hex.EncodeToString(sum[:]) {
					t.Fatalf("the upstream had %d of %d bytes (whole %v) of the legitimate upload", got.bytes, len(body), got.whole)
				}
			}
			if mode == gatewayconfig.CaptureModeHitOnly {
				// It matched nothing, and a hit_only gateway keeps nothing of it.
				if now := env.Gateway.Capture.Stats.Captured.Load(); now != recorded {
					t.Fatalf("%d legitimate upload(s) were recorded by a hit_only gateway", now-recorded)
				}
			}

			// The attack, in a note behind the file.
			for i, chunked := range []bool{false, true} {
				marker := fmt.Sprintf("attack-%d", i)
				got := sendUpload(env, "/api/upload", marker, streamUpload(size, []string{"First note."}, []string{streamAttack}), chunked)
				if got.err != nil || got.status != http.StatusForbidden || got.origin != "sentry" || !strings.HasPrefix(got.decision, "deny; policy=po_") {
					t.Fatalf("the attack behind the file (chunked %v): %+v", chunked, got)
				}
				// The upstream was sent the file and never the note: its request did not complete.
				env.WaitFor("the upstream to see the request end", 10*time.Second, func() bool { _, ok := up.of(marker); return ok })
				if had, _ := up.of(marker); had.whole || had.attacked || had.bytes == 0 {
					t.Fatalf("the upstream had %d bytes, whole %v, with the attack %v", had.bytes, had.whole, had.attacked)
				}
				// And the denial is evidence, with how it was reached.
				rec := recordByMarker(t, env, marker)
				insp := rec.HTTP.Decision.Inspection
				if insp == nil || len(insp.Results) != 1 || insp.StopReason != contract.InspectStopLimit || insp.Matcher != contract.BodyMatcherVersionV2 {
					t.Fatalf("inspection record %+v", insp)
				}
				if r := insp.Results[0]; r.Outcome != contract.InspectMatch || r.Applied != "denied" || !r.Streamed {
					t.Fatalf("the clause's result %+v", r)
				}
				if rec.HTTP.Response.Status != http.StatusForbidden || len(rec.HTTP.Decision.Matches) != 1 || rec.HTTP.Decision.Matches[0].Effect != "denied" {
					t.Fatalf("the record's decision %+v, status %d", rec.HTTP.Decision.Matches, rec.HTTP.Response.Status)
				}
				if body := rec.HTTP.Request.Body; body.Forwarded >= body.Received || body.Forwarded == 0 {
					t.Fatalf("the record says %d of %d bytes were forwarded", body.Forwarded, body.Received)
				}
			}

			// The attack in a note ahead of the file is decided before anything is forwarded, as before.
			got := sendUpload(env, "/api/upload", "attack-first", streamUpload(size, []string{streamAttack}, nil), false)
			if _, reached := up.of("attack-first"); got.status != http.StatusForbidden || reached {
				t.Fatalf("the attack ahead of the file: %+v, reached the upstream %v", got, reached)
			}
			if r := recordByMarker(t, env, "attack-first").HTTP.Decision.Inspection.Results[0]; r.Applied != "denied" || r.Streamed {
				t.Fatalf("the clause's result %+v", r)
			}

			// A note behind a delimiter that only some frameworks take for one, beyond the inspected prefix.
			hidden := streamUpload(size, nil, nil)
			hidden = append(bytes.TrimSuffix(hidden, []byte("\r\n--"+streamBoundary+"--\r\n")),
				[]byte("\n--"+streamBoundary+"\nContent-Disposition: form-data; name=\"note\"\n\n"+streamAttack+"\r\n--"+streamBoundary+"--\r\n")...)
			if got := sendUpload(env, "/api/upload", "hidden", hidden, false); got.status != http.StatusForbidden || got.origin != "sentry" {
				t.Fatalf("a hidden note: %+v (%v)", got, got.err)
			}
			env.WaitFor("the upstream to see the request end", 10*time.Second, func() bool { _, ok := up.of("hidden"); return ok })
			if had, _ := up.of("hidden"); had.whole {
				t.Fatal("the request with the hidden note completed at the upstream")
			}
			if r := recordByMarker(t, env, "hidden").HTTP.Decision.Inspection.Results[0]; r.Outcome != contract.InspectIndeterminate ||
				r.Reason != contract.InspectMalformedMultipart || r.Applied != "indeterminate_denied" || !r.Streamed {
				t.Fatalf("the clause's result %+v", r)
			}
			if rejected := env.Gateway.Producer.Stats.Rejected.Load(); rejected != 0 {
				t.Fatalf("the platform refused %d record(s)", rejected)
			}
		})
	}
}

// A clause that stops nothing is decided on the rest of the body too: a
// detection rule and a simulated deny say what they would have said of the
// whole upload, and a legitimate one is no longer reported for its size.
func TestWhatStopsNothingIsStillDecidedOnTheWholeUpload(t *testing.T) {
	up := &uploads{seen: map[string]arrived{}}
	sh := shieldedTargetWith(t, gatewayconfig.CaptureModeHitOnly, up)
	env := sh.env
	const size = 300 << 10
	sh.detect("loop.note_shape", "/api/watched", noteClause(contract.BodyIndeterminateDeny))
	rev := env.Gateway.Executor.Stats.LastAppliedRev.Load()
	sh.act("simulated", "/api/simulated", contract.ModeSimulate, noteClause(contract.BodyIndeterminateDeny))
	sh.applied(rev)
	sh.install("lenient", "/api/lenient", noteClause(contract.BodyIndeterminatePass))
	recorded := env.Gateway.Capture.Stats.Captured.Load()

	for _, path := range []string{"/api/watched", "/api/simulated", "/api/lenient"} {
		marker := "benign" + strings.ReplaceAll(path, "/", "-")
		if got := sendUpload(env, path, marker, streamUpload(size, nil, []string{"Thanks, all good."}), false); got.err != nil || got.status != http.StatusOK {
			t.Fatalf("a legitimate upload to %s: %+v", path, got)
		}
		if had, _ := up.of(marker); !had.whole {
			t.Fatalf("the upstream did not have the whole of the legitimate upload to %s", path)
		}
	}
	if now := env.Gateway.Capture.Stats.Captured.Load(); now != recorded {
		t.Fatalf("%d legitimate upload(s) were recorded: none matched anything", now-recorded)
	}

	// The attack behind the file is let through by what stops nothing, whole, and is on record.
	attack := streamUpload(size, nil, []string{streamAttack})
	if got := sendUpload(env, "/api/watched", "watched", attack, false); got.status != http.StatusOK {
		t.Fatalf("a detection rule stops nothing: %+v", got)
	}
	if had, _ := up.of("watched"); !had.whole || !had.attacked {
		t.Fatalf("the upstream had %+v of a request that only a detection rule matched", had)
	}
	if d := recordByMarker(t, env, "watched").HTTP.Decision.Detections; len(d) != 1 || d[0].RuleName != "loop.note_shape" || d[0].Indeterminate {
		t.Fatalf("detections %+v", d)
	}
	if got := sendUpload(env, "/api/simulated", "simulated", attack, true); got.status != http.StatusOK {
		t.Fatalf("a simulated deny stops nothing: %+v", got)
	}
	rec := recordByMarker(t, env, "simulated")
	if m := rec.HTTP.Decision.Matches; len(m) != 1 || m[0].Effect != "would_deny" || m[0].Indeterminate {
		t.Fatalf("matches %+v", m)
	}
	if r := rec.HTTP.Decision.Inspection.Results[0]; r.Outcome != contract.InspectMatch || r.Applied != "would_deny" || !r.Streamed {
		t.Fatalf("the simulated clause's result %+v", r)
	}

	// A clause that passes what it cannot decide: a note too long to hold is passed, the attack is denied.
	long := streamUpload(size, nil, []string{strings.Repeat("a", 70<<10)})
	if got := sendUpload(env, "/api/lenient", "long-note", long, false); got.status != http.StatusOK {
		t.Fatalf("a note too long to judge, under a clause that passes the undecided: %+v", got)
	}
	if had, _ := up.of("long-note"); !had.whole {
		t.Fatal("the upstream did not have the whole of the passed upload")
	}
	if got := sendUpload(env, "/api/lenient", "lenient-attack", attack, false); got.status != http.StatusForbidden || got.origin != "sentry" {
		t.Fatalf("the attack under a clause that passes the undecided: %+v", got)
	}

	// A client that leaves in the middle of an upload decides nothing, and breaks nothing.
	conn, err := net.Dial("tcp", strings.TrimPrefix(env.GatewayURL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /api/lenient HTTP/1.1\r\nHost: x\r\nContent-Type: %s\r\nContent-Length: %d\r\nX-Fixture-Marker: left\r\n\r\n", streamType, len(attack))
	_, _ = conn.Write(attack[:200<<10])
	_ = conn.Close()
	env.WaitFor("the upstream to see the abandoned upload end", 10*time.Second, func() bool { _, ok := up.of("left"); return ok })
	if had, _ := up.of("left"); had.whole || had.attacked {
		t.Fatalf("the upstream had %+v of an upload its client abandoned", had)
	}
	if got := sendUpload(env, "/api/lenient", "after", streamUpload(size, nil, []string{"Still here."}), false); got.status != http.StatusOK {
		t.Fatalf("an upload after an abandoned one: %+v", got)
	}
	if rejected := env.Gateway.Producer.Stats.Rejected.Load(); rejected != 0 {
		t.Fatalf("the platform refused %d record(s)", rejected)
	}
}
