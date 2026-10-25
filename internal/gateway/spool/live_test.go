package spool

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"
	"time"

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
