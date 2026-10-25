package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

type liveProducer struct {
	t      *testing.T
	c      *apiclient.Client
	epoch  string
	seq    uint64
	reqID  string
	policy contract.CapturePolicyRef
}

func (p *liveProducer) base(kind string) contract.ProducerRecord {
	now := time.Now().UTC()
	return contract.ProducerRecord{Format: contract.FormatProducerRecordV2, Kind: kind, CapturePolicy: p.policy,
		Identity:   contract.EvidenceIdentity{Installation: testenv.Installation, Target: testenv.Target, Producer: testenv.Producer, Epoch: p.epoch, Sequence: p.seq},
		ObservedAt: now, CompletedAt: now, SealedAt: now, Completeness: contract.Completeness{Status: contract.CompletenessComplete}, Blobs: []contract.BlobRef{}}
}

func (p *liveProducer) http(stage string, segments []contract.PartManifest, retained int64, sha string) contract.ProducerRecord {
	rec := p.base(contract.KindHTTPTransaction)
	body := contract.BodyAccounting{Declared: -1, Received: retained, Forwarded: retained, Retained: retained, SHA256: sha, Complete: stage == contract.StageFinal, Termination: contract.TermEOF}
	if retained > 0 {
		body.Part = contract.PartRequestBody
	}
	if stage == contract.StageOpen {
		body = contract.BodyAccounting{Declared: -1, Termination: contract.TermInProgress}
		rec.Completeness = contract.Completeness{Status: contract.CompletenessIncomplete, Reasons: []string{"transaction_open"}}
	}
	rec.HTTP = &contract.HTTPTransaction{RequestID: p.reqID, Stage: stage, Segments: segments,
		Connection:     contract.Connection{ConnectionID: strings.Repeat("c", 26), PeerAddress: "127.0.0.1:1", PeerIP: "127.0.0.1", PeerPort: "1", LocalAddress: "127.0.0.1:2"},
		ClientIdentity: contract.ClientIdentity{Method: contract.MethodDirect, TrustRule: contract.DirectTrustRule, IP: "127.0.0.1", Resolution: contract.ResolutionResolved},
		Request:        contract.HTTPRequest{Method: "POST", Scheme: "http", Host: "x", RequestURI: "/upload", Proto: "HTTP/1.1", Headers: map[string][]string{}, Body: body},
		Response:       contract.HTTPResponse{Status: 200, Origin: contract.OriginUpstream, Headers: map[string][]string{}, Body: contract.BodyAccounting{Declared: -1, Termination: contract.TermNoBody, Complete: true}},
		Decision:       contract.PolicyDecision{Disposition: contract.DispositionForwarded, Canonicalization: contract.CanonicalizationVersion}}
	return rec
}

func (p *liveProducer) segment(index int, offset int64, data []byte, open uint64, requestID string) contract.ProducerRecord {
	rec := p.base(contract.KindStreamSegment)
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	rec.Segment = &contract.StreamSegment{RequestID: requestID, Part: contract.PartRequestBody, Index: index, Offset: offset, Length: int64(len(data)), SHA256: sha, OpenRecord: open, FirstByteAt: rec.ObservedAt}
	rec.Blobs = []contract.BlobRef{{Part: contract.PartRequestBody, SHA256: sha, Size: int64(len(data))}}
	if _, err := p.c.UploadBlob(context.Background(), p.epoch, p.seq, contract.PartRequestBody, sha, int64(len(data)), bytes.NewReader(data)); err != nil {
		p.t.Fatalf("upload segment %d: %v", p.seq, err)
	}
	return rec
}

func (p *liveProducer) commit(rec contract.ProducerRecord) (contract.RecordReceipt, error) {
	return p.c.CommitRecord(context.Background(), &rec)
}

// EC-07: the platform holds live transactions to their contract: segments
// in order, overlaps refused, gaps recorded, the final manifest equal to the
// committed segments and the platform's own digest, nothing after the end,
// and no segment without its open-stage record.
func TestLiveTransactionCommitRules(t *testing.T) {
	env, reader, defender := setup(t, testenv.Options{NoGateway: true})
	p := &liveProducer{t: t, c: apiclient.New(env.PlatformURL(), env.Tokens["gw-1-producer"], nil), epoch: contract.NewEpoch(), reqID: contract.NewID("rq"),
		policy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred, Digest: strings.Repeat("0", 64)}}
	if _, err := p.c.RegisterEpoch(context.Background(), p.epoch); err != nil {
		t.Fatal(err)
	}
	expect := func(err error, reason string) {
		t.Helper()
		var apiErr *apiclient.Error
		if err == nil {
			t.Fatalf("accepted; want %s", reason)
		}
		if e, ok := err.(*apiclient.Error); ok {
			apiErr = e
		}
		if apiErr == nil || apiErr.Body.Details["reason"] != reason {
			t.Fatalf("got %v, want reason %s", err, reason)
		}
	}
	a, b := []byte("first-ten!"), []byte("after-gap")
	p.seq = 1
	if _, err := p.commit(p.http(contract.StageOpen, nil, 0, "")); err != nil {
		t.Fatal(err)
	}
	p.seq = 2
	seg0 := p.segment(0, 0, a, 1, p.reqID)
	if _, err := p.commit(seg0); err != nil {
		t.Fatal(err)
	}
	if r, err := p.commit(seg0); err != nil || !r.Duplicate {
		t.Fatalf("identical retry: %+v %v", r, err)
	}
	p.seq = 3
	expect(func() error { _, err := p.commit(p.segment(2, 10, b, 1, p.reqID)); return err }(), "segment_out_of_order")
	p.seq = 4
	expect(func() error { _, err := p.commit(p.segment(1, 5, b, 1, p.reqID)); return err }(), "range_conflict")
	p.seq = 5
	expect(func() error { _, err := p.commit(p.segment(0, 0, a, 1, contract.NewID("rq"))); return err }(), "segment_without_open_record")
	p.seq = 6
	expect(func() error { _, err := p.commit(p.segment(1, 20, b, 99, p.reqID)); return err }(), "segment_without_open_record")
	p.seq = 7
	if _, err := p.commit(p.segment(1, 20, b, 1, p.reqID)); err != nil {
		t.Fatal(err)
	}
	var view contract.TransactionView
	reader.do("GET", "/v1/transactions/"+p.reqID+"?target=demo-web", nil).into(t, &view)
	if view.State != "open" || len(view.Parts) != 1 || view.Parts[0].ContiguousBytes != 10 || len(view.Parts[0].Gaps) != 1 || view.Parts[0].Gaps[0] != (contract.ByteRange{Offset: 10, Length: 10}) {
		t.Fatalf("view %+v", view)
	}
	if r := reader.do("GET", "/v1/transactions/"+p.reqID+"/body/request_body?target=demo-web", nil); r.Status != 200 || string(r.Body) != string(a) {
		t.Fatalf("contiguous prefix %d %q", r.Status, r.Body)
	}
	if r := reader.do("GET", "/v1/transactions/"+p.reqID+"/body/request_body?target=demo-web&offset=20", nil); r.Status != 416 {
		t.Fatalf("read after a gap %d %s", r.Status, r.Body)
	}
	sum := sha256.Sum256(append(append([]byte{}, a...), b...))
	digest := hex.EncodeToString(sum[:])
	manifest := func(segs []contract.SegmentRef, gaps []contract.ByteRange, sha string) []contract.PartManifest {
		return []contract.PartManifest{{Part: contract.PartRequestBody, Segments: segs, Gaps: gaps, SHA256: sha}}
	}
	refs := []contract.SegmentRef{{Sequence: 2, Index: 0, Offset: 0, Length: 10, SHA256: seg0.Segment.SHA256}, {Sequence: 7, Index: 1, Offset: 20, Length: 9, SHA256: p.segment(9, 0, b, 1, "x").Segment.SHA256}}
	p.seq = 8
	expect(func() error {
		_, err := p.commit(p.http(contract.StageFinal, manifest(refs[:1], nil, digest), 10, digest))
		return err
	}(), "manifest_mismatch")
	wrong := strings.Repeat("f", 64)
	expect(func() error {
		_, err := p.commit(p.http(contract.StageFinal, manifest(refs, []contract.ByteRange{{Offset: 10, Length: 10}}, wrong), 19, wrong))
		return err
	}(), "manifest_digest_mismatch")
	final := p.http(contract.StageFinal, manifest(refs, []contract.ByteRange{{Offset: 10, Length: 10}}, digest), 19, digest)
	final.Completeness = contract.Completeness{Status: contract.CompletenessIncomplete, Reasons: []string{"request_body_gap"}}
	final.HTTP.Request.Body.Complete = false
	if _, err := p.commit(final); err != nil {
		t.Fatal(err)
	}
	reader.do("GET", "/v1/transactions/"+p.reqID+"?target=demo-web", nil).into(t, &view)
	if view.State != "final" || view.FinalEvidenceID == "" {
		t.Fatalf("final view %+v", view)
	}
	p.seq = 9
	expect(func() error { _, err := p.commit(p.segment(2, 29, b, 1, p.reqID)); return err }(), "transaction_closed")
	// Projections: the segment carries its transaction's source.
	var page contract.ObservationPage
	defender.do("POST", "/v1/observations/query", contract.ObservationQuery{Target: "demo-web", Limit: 50}).into(t, &page)
	segs := 0
	for _, o := range page.Observations {
		if o.Kind == contract.KindStreamSegment {
			segs++
			if o.Segment == nil || o.Segment.RequestID != p.reqID || o.Source == nil || o.Source.Key != "peer:127.0.0.1" {
				t.Fatalf("segment projection %+v source %+v", o.Segment, o.Source)
			}
		}
	}
	if segs != 2 {
		t.Fatalf("%d segment observations", segs)
	}
	_ = io.EOF
}
