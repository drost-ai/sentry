package spool

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

func newSpool(t *testing.T, dir, key string) *Spool {
	t.Helper()
	s, err := Open(Options{Dir: dir, KeyFile: key, Installation: "local-test", Target: "demo-web", Producer: "gw-1", MaxBytes: 1 << 30,
		CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred, Digest: strings.Repeat("a", 64)}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func paths(t *testing.T) (string, string) {
	root := t.TempDir()
	dir := filepath.Join(root, "spool")
	os.Mkdir(dir, 0o700)
	key := filepath.Join(root, "spool.key")
	if _, err := seal.GenerateKeyFile(key, "test"); err != nil {
		t.Fatal(err)
	}
	return dir, key
}

func httpRecord() contract.ProducerRecord {
	now := time.Now().UTC()
	return contract.ProducerRecord{Format: contract.FormatProducerRecord, Kind: contract.KindHTTPTransaction, ObservedAt: now, CompletedAt: now,
		Completeness: contract.Completeness{Status: contract.CompletenessComplete}, HTTP: &contract.HTTPTransaction{}}
}

func TestSealDeliverAndEpochStability(t *testing.T) {
	dir, key := paths(t)
	s := newSpool(t, dir, key)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { s.Run(stop); close(done) }()
	epoch := s.Epoch()
	c := s.NewCapture()
	io.WriteString(c.Writer(contract.PartRequestBody), "hello")
	parts := c.Finish()
	if parts[contract.PartRequestBody].Size != 5 {
		t.Fatalf("parts %+v", parts)
	}
	seq, err := s.Seal(c, httpRecord())
	if err != nil || seq != 1 {
		t.Fatalf("seal: %d %v", seq, err)
	}
	p, err := s.NextPending(0)
	if err != nil || p == nil || p.Record.Identity.Sequence != 1 || p.Record.Identity.Epoch != epoch {
		t.Fatalf("pending %+v %v", p, err)
	}
	r, size, err := p.OpenPart(contract.PartRequestBody)
	if err != nil || size != 5 {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(r)
	r.Close()
	if string(data) != "hello" {
		t.Fatalf("part %q", data)
	}
	if err := s.MarkDelivered(1); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.PendingRecords != 0 || st.Delivered != 1 || st.UsedBytes != 0 {
		t.Fatalf("stats %+v", st)
	}
	close(stop)
	<-done
	s.Close()
	s = newSpool(t, dir, key)
	defer s.Close()
	if s.Epoch() != epoch {
		t.Fatal("epoch changed across restart")
	}
}

func TestAbandonedAndOrphanedCapturesBecomeGaps(t *testing.T) {
	dir, key := paths(t)
	s := newSpool(t, dir, key)
	// An in-flight capture that never sealed (process crash mid-request).
	c := s.TrackedCapture()
	io.WriteString(c.Writer(contract.PartRequestBody), "in flight")
	// An in-flight capture that had not captured any byte yet (E03 SC-05:
	// counted through its marker).
	s.TrackedCapture()
	// A tracked capture that sealed leaves no marker behind.
	sealed := s.TrackedCapture()
	stopSealer, sealerDone := make(chan struct{}), make(chan struct{})
	go func() { s.Run(stopSealer); close(sealerDone) }()
	if _, err := s.Seal(sealed, gapRecord()); err != nil {
		t.Fatal(err)
	}
	close(stopSealer)
	<-sealerDone
	// A sealed-directory file with no committed record (crash between
	// rename and the sealing transaction).
	os.WriteFile(filepath.Join(dir, "sealed", "orphanid.request_body.ssb"), []byte("x"), 0o600)
	s.Close()

	s = newSpool(t, dir, key)
	st := s.Stats()
	if st.AbandonedOnOpen != 2 || st.OrphansOnOpen != 1 || st.GapRequests != 3 {
		t.Fatalf("recovery stats %+v", st)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "open"))
	if len(entries) != 0 {
		t.Fatal("abandoned capture files were not removed")
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { s.Run(stop); close(done) }()
	close(stop) // drains and flushes gaps
	<-done
	p, err := s.NextPending(1)
	if err != nil || p == nil || p.Record.Kind != contract.KindCaptureGap || p.Record.Gap.Reason != GapAbandoned || p.Record.Gap.Requests != 3 {
		t.Fatalf("gap record %+v %v", p, err)
	}
	if p.Record.Completeness.Status != contract.CompletenessIncomplete {
		t.Fatal("gap record must be incomplete")
	}
	s.Close()
}

func TestSpoolRefusesForeignIdentityOrKey(t *testing.T) {
	dir, key := paths(t)
	s := newSpool(t, dir, key)
	s.Close()
	if _, err := Open(Options{Dir: dir, KeyFile: key, Installation: "local-test", Target: "other-web", Producer: "gw-1"}); err == nil {
		t.Fatal("spool reopened for another target")
	}
	other := filepath.Join(t.TempDir(), "other.key")
	seal.GenerateKeyFile(other, "test")
	if _, err := Open(Options{Dir: dir, KeyFile: other, Installation: "local-test", Target: "demo-web", Producer: "gw-1"}); err == nil {
		t.Fatal("spool reopened with another key")
	}
}

// gapRecord is a minimal record the sealer accepts (a capture gap).
func gapRecord() contract.ProducerRecord {
	now := time.Now().UTC()
	return contract.ProducerRecord{Format: contract.FormatProducerRecordV2, Kind: contract.KindCaptureGap, ObservedAt: now, CompletedAt: now,
		Completeness: contract.Completeness{Status: contract.CompletenessIncomplete, Reasons: []string{"capture_gap:test"}},
		Gap:          &contract.CaptureGap{Reason: GapWriteErr, FirstAt: now, LastAt: now, Requests: 1}, Blobs: []contract.BlobRef{}}
}
