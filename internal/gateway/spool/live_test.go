package spool

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/drost-ai/sentry/internal/contract"
)

func openRecordBuilder(requestID string) OpenBuilder {
	return func() contract.ProducerRecord {
		now := time.Now().UTC()
		return contract.ProducerRecord{Format: contract.FormatProducerRecordV2, Kind: contract.KindHTTPTransaction, ObservedAt: now, CompletedAt: now,
			Completeness: contract.Completeness{Status: contract.CompletenessIncomplete, Reasons: []string{"transaction_open"}}, Blobs: []contract.BlobRef{},
			HTTP: &contract.HTTPTransaction{RequestID: requestID, Stage: contract.StageOpen,
				Connection:     contract.Connection{ConnectionID: strings.Repeat("a", 26), PeerAddress: "127.0.0.1:1", PeerIP: "127.0.0.1", PeerPort: "1", LocalAddress: "127.0.0.1:2"},
				ClientIdentity: contract.ClientIdentity{Method: contract.MethodDirect, TrustRule: contract.DirectTrustRule, IP: "127.0.0.1", Resolution: contract.ResolutionResolved},
				Request:        contract.HTTPRequest{Method: "POST", Scheme: "http", Host: "x", RequestURI: "/upload", Proto: "HTTP/1.1", Headers: map[string][]string{}, Body: contract.BodyAccounting{Declared: -1, Termination: contract.TermInProgress}},
				Response:       contract.HTTPResponse{Origin: contract.OriginUpstream, Headers: map[string][]string{}, Body: contract.BodyAccounting{Declared: -1, Termination: contract.TermInProgress}},
				Decision:       contract.PolicyDecision{Disposition: contract.DispositionForwarded, Canonicalization: contract.CanonicalizationVersion}}}
	}
}

func pendingAll(t *testing.T, s *Spool) []*Pending {
	t.Helper()
	var out []*Pending
	after := uint64(0)
	for {
		p, err := s.NextPending(after)
		if err != nil {
			t.Fatal(err)
		}
		if p == nil {
			return out
		}
		out = append(out, p)
		after = p.Seq
	}
}

// A live transaction cut short by a gateway stop is closed, after the
// restart, by an abandoned record listing exactly the sealed segments and
// the digest of their bytes; the unsealed tail is not claimed.
func TestLiveTransactionAbandonedAcrossRestart(t *testing.T) {
	dir, key := paths(t)
	s := newSpool(t, dir, key)
	var invalid []string
	s.SelfCheck = func(r *contract.ProducerRecord) {
		if err := r.Validate(); err != nil {
			invalid = append(invalid, err.Error())
		}
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { s.Run(stop); close(done) }()
	requestID := contract.NewID("rq")
	c := s.NewCapture()
	c.EnableLive(requestID, LiveConfig{After: 10 * time.Millisecond, SegmentBytes: 16, MaxSegmentBytes: 16, SegmentInterval: time.Hour}, openRecordBuilder(requestID))
	time.Sleep(50 * time.Millisecond)
	payload := []byte("0123456789abcdef0123456789ABCDEFtail-lost")
	io.WriteString(c.Writer(contract.PartRequestBody), string(payload))
	deadline := time.Now().Add(5 * time.Second)
	for len(pendingAll(t, s)) < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := pendingAll(t, s); len(got) != 3 || got[0].Record.Stage() != contract.StageOpen || got[1].Record.Kind != contract.KindStreamSegment || got[2].Record.Segment.Index != 1 {
		t.Fatalf("live records before the stop: %d", len(got))
	}
	// Stop without finishing the transaction (the process went away).
	close(stop)
	<-done
	s.db.Close()

	s = newSpool(t, dir, key)
	s.SelfCheck = func(r *contract.ProducerRecord) {
		if err := r.Validate(); err != nil {
			invalid = append(invalid, err.Error())
		}
	}
	stop, done = make(chan struct{}), make(chan struct{})
	go func() { s.Run(stop); close(done) }()
	defer func() { close(stop); <-done; s.Close() }()
	deadline = time.Now().Add(5 * time.Second)
	for (len(pendingAll(t, s)) < 4 || s.Stats().AbandonedLive < 1) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	all := pendingAll(t, s)
	if len(all) != 4 {
		t.Fatalf("records after restart: %d", len(all))
	}
	ab := all[3].Record
	sum := sha256.Sum256(payload[:32])
	if ab.Stage() != contract.StageAbandoned || len(ab.HTTP.Segments) != 1 || ab.HTTP.Segments[0].Retained() != 32 ||
		ab.HTTP.Segments[0].SHA256 != hex.EncodeToString(sum[:]) || ab.HTTP.Request.Body.Retained != 32 || ab.HTTP.Request.Body.Termination != contract.TermGatewayRestart ||
		ab.HTTP.Segments[0].Segments[0].Sequence != all[1].Seq || s.Stats().AbandonedLive != 1 {
		t.Fatalf("abandoned record %+v manifest %+v", ab.HTTP.Request.Body, ab.HTTP.Segments)
	}
	if err := ab.Validate(); err != nil || len(invalid) > 0 {
		t.Fatalf("abandoned record invalid: %v %v", err, invalid)
	}
}

// runSpool opens the spool and runs its sealer until the test ends or stop
// is called.
func runSpool(t *testing.T, dir, key string) (*Spool, func()) {
	t.Helper()
	s := newSpool(t, dir, key)
	stopc, done := make(chan struct{}), make(chan struct{})
	go func() { s.Run(stopc); close(done) }()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			close(stopc)
			<-done
			s.Close()
		}
	}
	t.Cleanup(stop)
	return s, stop
}

func waitPending(t *testing.T, s *Spool, n int) []*Pending {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(pendingAll(t, s)) < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	return pendingAll(t, s)
}

// terminals counts the final and abandoned records of a transaction.
func terminals(all []*Pending, requestID string) (final, abandoned int) {
	for _, p := range all {
		if h := p.Record.HTTP; h != nil && h.RequestID == requestID {
			switch h.Stage {
			case contract.StageFinal:
				final++
			case contract.StageAbandoned:
				abandoned++
			}
		}
	}
	return final, abandoned
}

func checkpoint(t *testing.T, s *Spool, requestID string) *liveEntry {
	t.Helper()
	var e *liveEntry
	if err := s.db.View(func(tx *bbolt.Tx) error {
		var err error
		e, err = s.loadLive(tx, requestID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

func restoreCheckpoint(t *testing.T, s *Spool, e *liveEntry) {
	t.Helper()
	if err := s.db.Update(func(tx *bbolt.Tx) error { return s.putLive(tx, e) }); err != nil {
		t.Fatal(err)
	}
}

// startLive opens a live transaction and waits for its open record and
// two sealed segments.
func startLive(t *testing.T, s *Spool) (*Capture, string) {
	t.Helper()
	requestID := contract.NewID("rq")
	c := s.NewCapture()
	c.EnableLive(requestID, LiveConfig{After: 10 * time.Millisecond, SegmentBytes: 16, MaxSegmentBytes: 16, SegmentInterval: time.Hour}, openRecordBuilder(requestID))
	time.Sleep(50 * time.Millisecond)
	io.WriteString(c.Writer(contract.PartRequestBody), "0123456789abcdef0123456789ABCDEFtail")
	if got := waitPending(t, s, 3); len(got) != 3 {
		t.Fatalf("live records: %d", len(got))
	}
	return c, requestID
}

// EC-14 EL-04: the final record and the removal of the live checkpoint
// commit together, so a restart never closes a finished transaction a
// second time. Restart reconciliation also consults committed records: a
// checkpoint left beside its final record (as the earlier two-step commit
// could leave after an interruption) is removed without an abandoned
// record. Across restarts and lost delivery acknowledgments the final
// record keeps its sequence.
func TestLiveFinalAndCheckpointCommitTogether(t *testing.T) {
	dir, key := paths(t)
	s, stop := runSpool(t, dir, key)
	c, requestID := startLive(t, s)
	before := checkpoint(t, s, requestID)
	if before == nil || before.OpenSeq == 0 {
		t.Fatal("no checkpoint while the transaction is open")
	}
	c.Finish()
	final := openRecordBuilder(requestID)()
	final.Completeness = contract.Completeness{Status: contract.CompletenessComplete}
	seq, err := s.Seal(c, final)
	if err != nil {
		t.Fatal(err)
	}
	if checkpoint(t, s, requestID) != nil {
		t.Fatal("the checkpoint outlived the committed final record")
	}
	// The state an interrupted two-step finalization left behind.
	restoreCheckpoint(t, s, before)
	stop()

	for restart := 0; restart < 2; restart++ {
		s, stop = runSpool(t, dir, key)
		deadline := time.Now().Add(5 * time.Second)
		for checkpoint(t, s, requestID) != nil && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		all := pendingAll(t, s)
		f, a := terminals(all, requestID)
		if checkpoint(t, s, requestID) != nil || f != 1 || a != 0 || s.Stats().AbandonedLive != 0 || all[len(all)-1].Seq != seq {
			t.Fatalf("restart %d: final %d abandoned %d records %d checkpoint %v", restart, f, a, len(all), checkpoint(t, s, requestID) != nil)
		}
		// A delivery acknowledgment lost before the stop: everything but
		// the final record was acknowledged, the final record is retried
		// under the same sequence.
		for _, p := range all[:len(all)-1] {
			s.MarkDelivered(p.Seq)
		}
		stop()
	}
}

// EL-04: an abandoned record and the removal of its checkpoint also commit
// together; a transaction is abandoned once, never again at a later
// restart, and never after a committed abandoned record (from an earlier
// two-step commit).
func TestLiveAbandonedOnceAcrossRestarts(t *testing.T) {
	dir, key := paths(t)
	s, stop := runSpool(t, dir, key)
	_, requestID := startLive(t, s)
	before := checkpoint(t, s, requestID)
	stop() // the process went away with the transaction open

	for restart := 0; restart < 3; restart++ {
		s, stop = runSpool(t, dir, key)
		all := waitPending(t, s, 4)
		deadline := time.Now().Add(5 * time.Second)
		for checkpoint(t, s, requestID) != nil && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		all = pendingAll(t, s)
		if f, a := terminals(all, requestID); f != 0 || a != 1 || checkpoint(t, s, requestID) != nil {
			t.Fatalf("restart %d: final %d abandoned %d checkpoint %v", restart, f, a, checkpoint(t, s, requestID) != nil)
		}
		if restart == 1 {
			restoreCheckpoint(t, s, before)
		}
		stop()
	}
}
