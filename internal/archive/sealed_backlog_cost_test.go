package archive_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// This separates an already-durable unarchived debt from a fixed new input.
// Seed admission is deliberately OUTSIDE timing: never call this a complete
// lifecycle, sustained workload or capacity test.
func TestRealCustodyFixedArrivalDebtCost(t *testing.T) {
	if os.Getenv("SENTRY_E10_FIXED_DEBT") != "1" {
		t.Skip("explicit fixed-arrival archive debt cost gate")
	}
	debt, err := strconv.Atoi(os.Getenv("SENTRY_E10_DEBT_NATIVE"))
	if err != nil || debt < 0 || debt > 30000 || debt%2 != 0 {
		t.Fatal("invalid durable native debt")
	}
	on := os.Getenv("SENTRY_E10_SEALED") == "1"
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	e.ar.EnableNativeFramePublicationExperiment()
	if on {
		nativeReviewEnable(t, e, e.ar.Config().Class)
	}
	bindings := mixedCostRegister(t, e)
	var seeded []string
	if debt > 0 {
		seeded = mixedCostAdmit(t, e, bindings, 1, debt/2)
	}
	// Count actual pending custody before observing the fixed new batch.
	pending := 0
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range seeded {
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c == nil || c.State != contract.ArchivePending || c.CommittedAt != nil {
				t.Fatal("seed is not durable pending archive debt", c)
			}
			pending++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pending != debt || len(traces) != 0 {
		t.Fatal("debt was fabricated or already archived", pending, len(traces))
	}
	writerdiag.Enable(true)
	writerdiag.Reset()
	defer writerdiag.Enable(false)
	before := e.st.WriterTime()
	start := time.Now()
	fresh := mixedCostAdmit(t, e, bindings, debt/2+1, 448)
	http := realCustodyCostHTTPInline(t, e, 128)
	all := append(append(append([]string(nil), seeded...), fresh...), http...)
	e.advance(31 * time.Second)
	for range 2 {
		if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.SealEvidenceGroups(256); return err }); err != nil {
			t.Fatal(err)
		}
	}
	lease := e.lease("fixed-arrival-debt")
	for range (len(all)+1023)/1024 + 20 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, tr := range traces {
			n += tr.Records
		}
		if n >= len(all) {
			break
		}
	}
	wall := time.Since(start)
	successful := e.st.WriterTime() - before
	snapshot := writerdiag.Take()
	writerdiag.Enable(false)
	var archiveHeld int64
	for _, p := range snapshot.Phases {
		if p.Class == writerdiag.ClassArchive && p.Phase == writerdiag.PhaseHeld {
			archiveHeld += int64(p.Sum)
		}
	}
	for _, id := range all {
		if c := e.custody(id); c == nil || c.State != contract.ArchiveCommitted {
			t.Fatal("fixed/debt population not committed", id, c)
		}
	}
	cold := archive.NewCold(e.st, e.reader, e.kp)
	defer cold.Purge()
	for _, id := range all {
		remote, err := cold.Envelope(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		var hot []byte
		if err := e.st.View(func(tx *store.Tx) error { var err error; hot, err = tx.RecordEnvelope(id); return err }); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(remote, hot) {
			t.Fatal("debt/new envelope changed", id)
		}
	}
	for _, id := range http {
		for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody} {
			r, err := cold.OpenPart(context.Background(), id, part)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(r)
			r.Close()
			if err != nil {
				t.Fatal(err)
			}
			want := byte('q')
			if part == contract.PartResponseBody {
				want = 's'
			}
			if !bytes.Equal(body, bytes.Repeat([]byte{want}, 4096)) {
				t.Fatal("fixed HTTP input incomplete", id, part)
			}
		}
	}
	semantic, frames := realCostCustodySemantics(t, e, all)
	result := map[string]any{"scope": "fixed new896native+128HTTP against durable native archive debt; seed admission untimed; no lifecycle/retention/detection/operator/sustained/capacity claim", "sealed": on, "durable_pending_seed": pending, "new_native": len(fresh), "new_http": len(http), "archived_total": len(all), "archive_writer_held_ns": archiveHeld, "archive_held_ns_per_archived_record": float64(archiveHeld) / float64(len(all)), "store_successful_ns": int64(successful), "timed_wall_ns": int64(wall), "custody_semantics_digest": semantic, "custody_frames": frames, "segments": traces, "writer": snapshot}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("fixed_arrival_debt_cost=%s", raw)
}
