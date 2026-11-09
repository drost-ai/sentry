package archive_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func TestRealSealedCustodyLifecycleCost(t *testing.T) {
	if os.Getenv("SENTRY_E10_REAL_COST") != "1" {
		t.Skip("explicit actual custody lifecycle cost gate")
	}
	on := os.Getenv("SENTRY_E10_SEALED") == "1"
	debt := 0
	if raw := os.Getenv("SENTRY_E10_REAL_EXTRA_NATIVE"); raw != "" {
		var err error
		debt, err = strconv.Atoi(raw)
		if err != nil || debt < 0 || debt > 30000 || debt%2 != 0 {
			t.Fatal("invalid proportional all-input cohort")
		}
	}
	nativeCount := 896 + debt
	httpCount := (nativeCount + 6) / 7
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	e.ar.EnableNativeFramePublicationExperiment()
	if on {
		nativeReviewEnable(t, e, e.ar.Config().Class)
	}
	bindings := mixedCostRegister(t, e)
	writerdiag.Enable(true)
	writerdiag.Reset()
	defer writerdiag.Enable(false)
	before := e.st.WriterTime()
	began := time.Now()
	ids := mixedCostAdmit(t, e, bindings, 1, nativeCount/2)
	httpIDs := realCustodyCostHTTPInline(t, e, httpCount)
	ids = append(ids, httpIDs...)
	e.advance(31 * time.Second)
	// Both arms pay the same committed closure/anchor calls. The new arm also
	// pays actual complete-member MAC verification, page storage and binding.
	for range 2 {
		if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.SealEvidenceGroups(256); return err }); err != nil {
			t.Fatal(err)
		}
	}
	lease := e.lease("real-custody-cost")
	for range (len(ids)+1023)/1024 + 20 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
		archived := 0
		for _, tr := range traces {
			archived += tr.Records
		}
		if archived >= len(ids) {
			break
		}
	}
	wall := time.Since(began)
	successful := e.st.WriterTime() - before
	stats := writerdiag.Take()
	var held int64
	for _, p := range stats.Phases {
		if p.Phase == writerdiag.PhaseHeld {
			held += int64(p.Sum)
		}
	}
	// Independent actual effective-custody, hot/cold envelope and BOTH HTTP body
	// readback occurs after timing, identically for both arms.
	cold := archive.NewCold(e.st, e.reader, e.kp)
	defer cold.Purge()
	nativeRows := 0
	for _, id := range ids {
		c := e.custody(id)
		if c == nil || c.State != contract.ArchiveCommitted {
			t.Fatal("offered evidence not committed", id, c)
		}
		remote, err := cold.Envelope(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		var local []byte
		if err := e.st.View(func(tx *store.Tx) error { var err error; local, err = tx.RecordEnvelope(id); return err }); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(local, remote) {
			t.Fatal("archive envelope mismatch", id)
		}
	}
	for _, id := range httpIDs {
		for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody} {
			r, err := cold.OpenPart(context.Background(), id, part)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(r)
			r.Close()
			if err != nil {
				t.Fatal(err)
			}
			want := bytes.Repeat([]byte("q"), 4096)
			if part == contract.PartResponseBody {
				want = bytes.Repeat([]byte("s"), 4096)
			}
			if !bytes.Equal(raw, want) {
				t.Fatal("incomplete HTTP exchange")
			}
		}
	}
	nativeSet := map[string]bool{}
	for _, id := range ids[:nativeCount] {
		nativeSet[id] = true
	}
	if err := e.st.View(func(tx *store.Tx) error {
		return tx.ForEach("custody", "", "", func(id string, _ []byte) error {
			if nativeSet[id] {
				nativeRows++
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if on && nativeRows != 0 {
		t.Fatal("real native mode recreated per-record custody", nativeRows)
	}
	if !on && nativeRows != nativeCount {
		t.Fatal("baseline bookkeeping changed", nativeRows)
	}
	semantic, frames := realCostCustodySemantics(t, e, ids)
	inputIDs := append([]string(nil), ids...)
	sort.Strings(inputIDs)
	inputDigest := sha256.Sum256([]byte(fmt.Sprint(inputIDs)))
	plain := int64(0)
	seen := map[string]bool{}
	for _, trace := range traces {
		seg := e.segment(trace.SegmentID)
		if seg == nil || seg.State != archive.StateCommitted {
			t.Fatal("trace names no committed segment")
		}
		plain += seg.Bytes
		for _, id := range seg.Entries {
			if seen[id] {
				t.Fatal("duplicate committed membership", id)
			}
			seen[id] = true
		}
	}
	if len(seen) != len(ids) {
		t.Fatal("committed segment ledger differs from offered input")
	}
	result := map[string]any{"scope": "real admission+sealing+claim+object/manifest+strictframes; retention/detection/protection/recovery not a capacity gate", "input_identity_digest": hex.EncodeToString(inputDigest[:]), "custody_semantics_digest": semantic, "custody_frames": frames, "plaintext_bytes": plain, "sealed": on, "members": len(ids), "native": nativeCount, "http": httpCount, "extra_native_all_input": debt, "backend_held_ns": held, "store_successful_ns": int64(successful), "wall_ns": int64(wall), "native_custody_rows": nativeRows, "segments": traces, "writer": stats}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("real_sealed_custody_cost=%s", raw)
}

func realCustodyCostHTTPInline(t *testing.T, e *env, n int) []string {
	t.Helper()
	var ids []string
	var records []*contract.ProducerRecord
	var blobs []store.InlineBlob
	var owners []int
	flush := func() {
		if len(records) == 0 {
			return
		}
		results, err := e.st.CommitRecordsWithInline(e.binding, records, blobs, owners, e.ing.Project)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range results {
			if r.Err != nil || r.Receipt.Archive != contract.ArchivePending {
				t.Fatal("inline HTTP receipt", r)
			}
			ids = append(ids, r.Receipt.EvidenceID)
		}
		records = nil
		blobs = nil
		owners = nil
	}
	for i := 0; i < n; i++ {
		e.seq++
		at := e.now()
		requestBody := bytes.Repeat([]byte("q"), 4096)
		responseBody := bytes.Repeat([]byte("s"), 4096)
		bodyFor := func(part string) []byte {
			if part == contract.PartRequestBody {
				return requestBody
			}
			return responseBody
		}
		acct := func(part string) contract.BodyAccounting {
			return contract.BodyAccounting{Declared: 4096, Received: 4096, Forwarded: 4096, Retained: 4096, Complete: true, Termination: contract.TermEOF, SHA256: digest(bodyFor(part)), Part: part}
		}
		rec := &contract.ProducerRecord{Format: contract.FormatProducerRecord, Identity: contract.EvidenceIdentity{Installation: inst, Target: e.binding.Target, Producer: e.binding.Producer, Epoch: e.epoch, Sequence: e.seq}, Kind: contract.KindHTTPTransaction, CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred, Digest: strings.Repeat("0", 64)}, ObservedAt: at, CompletedAt: at, SealedAt: at, Completeness: contract.Completeness{Status: contract.CompletenessComplete}, HTTP: &contract.HTTPTransaction{Connection: contract.Connection{PeerIP: "192.0.2.7"}, ClientIdentity: contract.ClientIdentity{Method: "direct", TrustRule: "direct-edge-v1", IP: "192.0.2.7"}, Request: contract.HTTPRequest{Method: "POST", Scheme: "http", RequestURI: fmt.Sprintf("/mixed/%d", i), Headers: map[string][]string{}, Body: acct(contract.PartRequestBody)}, Response: contract.HTTPResponse{Status: 200, Origin: contract.OriginUpstream, Headers: map[string][]string{}, Body: acct(contract.PartResponseBody)}, Decision: contract.PolicyDecision{Disposition: contract.DispositionForwarded, Canonicalization: contract.CanonicalizationVersion}}}

		for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody} {
			body := bodyFor(part)
			rec.Blobs = append(rec.Blobs, contract.BlobRef{Part: part, SHA256: digest(body), Size: 4096})
			blobs = append(blobs, store.InlineBlob{Epoch: e.epoch, Seq: e.seq, Part: part, SHA256: digest(body), Data: body})
			owners = append(owners, len(records))
		}
		if err := rec.Validate(); err != nil {
			t.Fatal(err)
		}
		records = append(records, rec)
		if len(records) == 32 {
			flush()
		}

	}
	flush()
	return ids
}

// Compare per-record public transitions independently of segment packing and
// frame order. Exact frame order remains separately measured by the oracle;
// this digest must not be presented as proof of byte-identical frame streams.
func realCostCustodySemantics(t *testing.T, e *env, ids []string) (string, int) {
	t.Helper()
	expected := map[string]bool{}
	for _, id := range ids {
		expected[id] = true
	}
	seen := map[string]bool{}
	var changes []string
	var after uint64
	frames := 0
	for {
		page, next, head, _, err := e.st.ReadEvents(after, 10000, 10000, func(event *contract.Event) bool {
			return event.Type == contract.EventSensorCustodyBatch || event.Type == contract.EventSensorCustody || event.Type == contract.EventCustodyChanged
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range page {
			var batch []contract.CustodyEventData
			if event.Type == contract.EventSensorCustodyBatch {
				var b contract.SensorCustodyBatchData
				if json.Unmarshal(event.Data, &b) != nil {
					t.Fatal("bad native frame")
				}
				batch = b.Changes
			} else {
				var c contract.CustodyEventData
				if json.Unmarshal(event.Data, &c) != nil {
					t.Fatal("bad custody event")
				}
				batch = []contract.CustodyEventData{c}
			}
			frames++
			for _, c := range batch {
				if !expected[c.EvidenceID] || seen[c.EvidenceID] || c.Revision != 2 || c.State != contract.ArchiveCommitted || c.Transition != contract.CustodyCommitted {
					t.Fatal("missing/extra/inconsistent actual custody change", c)
				}
				seen[c.EvidenceID] = true
				c.SegmentID = ""
				raw, err := json.Marshal(struct {
					Target string
					Change contract.CustodyEventData
				}{event.Target, c})
				if err != nil {
					t.Fatal(err)
				}
				changes = append(changes, string(raw))
			}
		}
		if next >= head {
			break
		}
		if next <= after {
			t.Fatal("custody journal scan stalled")
		}
		after = next
	}
	if len(seen) != len(expected) {
		t.Fatal("custody journal did not cover every offered record", len(seen), len(expected))
	}
	sort.Strings(changes)
	sum := sha256.Sum256([]byte(strings.Join(changes, "\n")))
	return hex.EncodeToString(sum[:]), frames
}
