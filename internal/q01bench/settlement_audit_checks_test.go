package q01bench

import (
	"context"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func TestBucketAuditCoversActualGroupSettlementScheduling(t *testing.T) {
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	// A short-lived unit fixture exercises the real lifecycle, not the
	// full-load qualification profile or its production timing objectives.
	cfg.GroupRetention, cfg.Metadata, cfg.BucketAudit = true, true, true
	cfg.ArchiveMode, cfg.RetentionSeconds, cfg.GroupBucketSeconds = "none", 2, 1
	b := newBench(t, t.TempDir(), cfg)
	g := &gen{cfg: b.gcfg}
	records := g.batch(0, 1, time.Now().UTC(), false, false)
	client := apiclient.New(b.env.PlatformURL(), b.gcfg.Tokens[0], nil)
	var receipt contract.ProducerBatchReceipt
	if err := client.Do(t.Context(), "POST", "/v1/sensor-producer/record-batches", contract.SensorBatch{Format: contract.FormatSensorBatch, Records: records}, &receipt); err != nil {
		t.Fatal(err)
	}
	if len(receipt.Results) != 1 || receipt.Results[0].Receipt == nil {
		t.Fatal("fixture record was not committed", receipt)
	}
	var groupID string
	if err := b.env.Store().View(func(tx *store.Tx) error {
		group, err := tx.EvidenceGroupFor(records[0].Identity.EvidenceID())
		if group == nil {
			t.Fatal("fixture record not grouped")
		}
		groupID = group.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	stop := b.startBucketAudit()
	defer stop()
	deadline := time.Now().Add(6 * time.Second)
	blocked := false
	for time.Now().Before(deadline) && !blocked {
		if err := b.env.Store().Update(func(tx *store.Tx) error {
			if err := tx.SealEvidenceGroup(groupID); err != nil {
				return err
			}
			out, err := tx.RetireEvidenceGroup(groupID, func(*store.Tx) error { return nil })
			blocked = out.Deferred == "unsettled_source"
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if !blocked {
			time.Sleep(25 * time.Millisecond)
		}
	}
	if !blocked {
		t.Fatal("test never registered an actual source-blocked group")
	}
	req := contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: b.gcfg.sourceEpoch(0), SettledThrough: 1, RestoreIncarnation: b.env.Store().Incarnation(), IdempotencyKey: "audit-group-settlement"}
	if err := client.Do(context.Background(), "POST", "/v1/sensor-producer/settlements", req, nil); err != nil {
		t.Fatal(err)
	}
	if err := b.env.Store().Update(func(tx *store.Tx) error { return tx.DrainGroupSettlementWakes(8, func(*store.Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	stop()
	snapshot := writerdiag.Take().BucketAudit
	if err := auditCoverage(snapshot); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, row := range snapshot.Writes {
		if row.Puts > 0 {
			found[row.Bucket] = true
		}
	}
	if !found["group_settlement_wait"] || !found["group_settlement_wake"] {
		t.Fatal("actual settlement writes missing from the cost audit", found)
	}
}
