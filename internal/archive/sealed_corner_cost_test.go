package archive_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func cornerRegisterTarget(t *testing.T, e *env, target string) []store.ProducerBinding {
	t.Helper()
	var out []store.ProducerBinding
	for p := 0; p < 2; p++ {
		rec := mixedCostSensor(target, p, 1, e.now())
		b := store.ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: target, Producer: rec.Identity.Producer}
		if err := e.st.Update(func(tx *store.Tx) error {
			return tx.PutSensorSource(contract.SensorSource{Format: contract.FormatSensorSource, Target: target, Producer: b.Producer, Cluster: rec.Scope.Cluster, NodeUID: rec.Scope.NodeUID, Kinds: mixedCostKinds, Planes: []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow, contract.PlaneLog}, CreatedAt: e.now()})
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.RegisterEpoch(b, rec.Identity.Epoch); err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// Complement the nominal gate with many small target scopes and repeated young
// wakes. Every timed arm pays admission, deferred work, closure, complete seals,
// real object/manifest IO and publication. Validation is independent and untimed.
func TestRealSealedCustodyCornerCost(t *testing.T) {
	variant := os.Getenv("SENTRY_E10_COST_CORNER")
	if variant == "" {
		t.Skip("explicit real corner lifecycle cost gate")
	}
	if variant != "targets32" && variant != "young" {
		t.Fatal("unknown cost corner")
	}
	mode := os.Getenv("SENTRY_E10_SEALED")
	if mode != "0" && mode != "1" {
		t.Fatal("explicit requested arm SENTRY_E10_SEALED=0/1 required")
	}
	on := mode == "1"
	var traces []archive.SegmentTrace
	age := time.Second
	if variant == "young" {
		age = 30 * time.Second
	}
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: age, SegmentMaxRecords: 256, IndexedWork: true, Trace: func(tr archive.SegmentTrace) { traces = append(traces, tr) }})
	if err := e.st.ConfigureEvidenceGroups(store.GroupRetention{JournalSeconds: 600, HistorySeconds: 600, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 1024, MaxProtectedBytes: 128 << 20}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	e.ar.EnableGroupSummariesExperiment()
	e.ar.EnablePlacementHintsExperiment()
	e.ar.EnableNativeFramePublicationExperiment()
	cfg := *e.st.GroupRetention()
	if variant == "targets32" {
		cfg.Slots = 512
	}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	if on {
		nativeReviewEnable(t, e, e.ar.Config().Class)
	}
	if e.st.UsesSealedCustody() != on {
		t.Fatal("actual persisted custody mode differs from requested arm")
	}
	if (e.st.GroupRetention().CustodyMode == store.SealedGroupCustodyV1) != on {
		t.Fatal("stored group configuration differs from requested arm")
	}
	var sources [][]store.ProducerBinding
	targets := 1
	if variant == "targets32" {
		targets = 32
	}
	for n := 0; n < targets; n++ {
		target := "demo-web"
		if n > 0 {
			target = fmt.Sprintf("small-target-%02d", n)
		}
		sources = append(sources, cornerRegisterTarget(t, e, target))
	}
	lease := e.lease("real-corner-cost")
	writerdiag.Enable(true)
	writerdiag.Reset()
	defer writerdiag.Enable(false)
	before := e.st.WriterTime()
	start := time.Now()
	var ids, httpIDs []string
	if variant == "targets32" {
		for _, bindings := range sources {
			ids = append(ids, mixedCostAdmit(t, e, bindings, 1, 100)...)
		}
		httpIDs = realCustodyCostHTTPInline(t, e, (len(ids)+6)/7)
	} else {
		for wave := 0; wave < 4; wave++ {
			ids = append(ids, mixedCostAdmit(t, e, sources[0], 51+wave*16, 16)...)
			httpIDs = append(httpIDs, realCustodyCostHTTPInline(t, e, 16)...)
			if err := e.ar.Step(ctx, lease); err != nil {
				t.Fatal(err)
			}
			if len(traces) != 0 {
				t.Fatal("young corner archived before its declared max-age")
			}
			e.advance(500 * time.Millisecond)
		}
		e.advance(27 * time.Second) // T29: closure/seal work is paid, age30 still blocks publication.
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
		if len(traces) != 0 {
			t.Fatal("publication occurred in the explicit T29 deferred wake")
		}

	}
	ids = append(ids, httpIDs...)
	if variant == "young" {
		e.advance(2 * time.Second)
	} else {
		e.advance(31 * time.Second)
	}
	for range 2 {
		if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.SealEvidenceGroups(512); return err }); err != nil {
			t.Fatal(err)
		}
	}
	for range len(ids)/256 + 32 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, tr := range traces {
			count += tr.Records
		}
		if count == len(ids) {
			break
		}
	}
	wall := time.Since(start)
	successful := e.st.WriterTime() - before
	snapshot := writerdiag.Take()
	writerdiag.Enable(false)
	var held int64
	for _, phase := range snapshot.Phases {
		if phase.Phase == writerdiag.PhaseHeld {
			held += int64(phase.Sum)
		}
	}
	cold := archive.NewCold(e.st, e.reader, e.kp)
	defer cold.Purge()
	nativeRows := 0
	seen := map[string]bool{}
	var plain int64
	for _, tr := range traces {
		seg := e.segment(tr.SegmentID)
		if seg == nil || seg.State != archive.StateCommitted {
			t.Fatal("noncommitted segment")
		}
		plain += seg.Bytes
		for _, id := range seg.Entries {
			if seen[id] {
				t.Fatal("duplicate segment membership", id)
			}
			seen[id] = true
		}
	}
	if len(seen) != len(ids) {
		t.Fatal("corner did not archive the complete offered set", len(seen), len(ids))
	}
	for offset := 0; offset < len(ids); offset += 32 {
		batch := ids[offset:min(offset+32, len(ids))]
		hotBodies := map[string][]byte{}
		if err := e.st.View(func(tx *store.Tx) error {
			tx.Prefetch("records", batch)
			tx.Prefetch("envelopes", batch)
			archive.PrefetchCustody(tx, batch)
			for _, id := range batch {
				c, err := archive.GetCustody(tx, id)
				if err != nil {
					return err
				}
				if c == nil || c.State != contract.ArchiveCommitted || c.Revision() != 2 {
					t.Fatal("wrong effective custody", id, c)
				}
				hot, err := tx.RecordEnvelope(id)
				if err != nil {
					return err
				}
				hotBodies[id] = hot
				if tx.GetRaw("custody", id) != nil {
					nativeRows++
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for _, id := range batch {
			remote, err := cold.Envelope(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(remote, hotBodies[id]) {
				t.Fatal("corner cold/hot evidence differs", id)
			}
		}
	}

	for _, id := range httpIDs {
		for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody} {
			reader, err := cold.OpenPart(ctx, id, part)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(reader)
			reader.Close()
			if err != nil {
				t.Fatal(err)
			}
			char := byte('q')
			if part == contract.PartResponseBody {
				char = 's'
			}
			if !bytes.Equal(body, bytes.Repeat([]byte{char}, 4096)) {
				t.Fatal("corner HTTP body changed")
			}
		}
	}
	// Legacy HTTP custody rows are required; only ordinary native rows disappear.
	if on && nativeRows != len(httpIDs) {
		t.Fatal("ordinary native per-record custody rows remain", nativeRows, len(httpIDs))
	}
	if !on && nativeRows != len(ids) {
		t.Fatal("baseline custody population changed", nativeRows, len(ids))
	}
	semantic, frames := realCostCustodySemantics(t, e, ids)
	sorted := append([]string(nil), ids...)
	sort.Strings(sorted)
	digest := sha256.Sum256([]byte(strings.Join(sorted, "\n")))
	raw, err := json.Marshal(map[string]any{"scope": "real complete lifecycle cost corner; no retention/detection/operators/sustained/capacity", "variant": variant, "sealed": on, "targets": targets, "group_slots": e.st.GroupRetention().Slots, "segment_max_age_ns": int64(e.ar.Config().SegmentMaxAge), "age_schedule": "young waves0/0.5/1/1.5s, deferred wake29s, final31s; target32 alladmission0s final31s", "sources_per_target": 2, "members": len(ids), "http": len(httpIDs), "plaintext_bytes": plain, "input_identity_digest": hex.EncodeToString(digest[:]), "custody_semantics_digest": semantic, "custody_frames": frames, "legacy_custody_rows": nativeRows, "backend_held_ns": held, "store_successful_ns": int64(successful), "wall_ns": int64(wall), "writer": snapshot, "segments": traces})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("real_corner_cost=%s", raw)
}
