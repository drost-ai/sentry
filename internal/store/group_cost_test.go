package store

import (
	"context"
	"encoding/json"
	"github.com/drost-ai/sentry/internal/contract"
	"os"
	"testing"
	"time"
)

// This opt-in gate uses real sensor admission, encrypted envelopes, indexes,
// journal events, source settlement, per-owner protection and actual cleanup.
// Physical page work is timed separately and is not asserted constant.
func TestEvidenceGroupCompleteCoordinatorCostGate(t *testing.T) {
	if os.Getenv("SENTRY_E08_COST_GATE") != "1" {
		t.Skip("explicit complete lifecycle cost screen")
	}
	type measured struct {
		Members       int
		IngestKeys    uint64
		Retire        Cost
		PhysicalNanos int64
		PhysicalDrops uint64
	}
	var results []measured
	for _, n := range []int{1000, 10000} {
		e := newEnv(t)
		s := e.open(t, nil)
		now := time.Now().UTC()
		s.clock = func() time.Time { return now }
		c := testGroupRetention()
		c.MaxRecords = 100000
		if err := s.ConfigureEvidenceGroups(c); err != nil {
			t.Fatal(err)
		}
		before := s.BackendWrites()
		first := commitSensor(t, s, 1)
		for offset := 2; offset <= n; offset += 128 {
			var records []*contract.SensorRecord
			for i := offset; i <= n && i < offset+128; i++ {
				records = append(records, layoutSensorRecord(uint64(i)))
			}
			got, err := s.CommitSensorRecords(layoutSensor, records, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range got {
				if r.Err != nil {
					t.Fatal(r.Err)
				}
			}
		}
		ingestKeys := s.BackendWrites() - before
		var gid string
		if err := s.Update(func(tx *Tx) error {
			g, err := tx.EvidenceGroupFor(first)
			if err != nil {
				return err
			}
			gid = g.ID
			if g.Count != uint64(n) {
				t.Fatal("admission omitted members", g.Count, n)
			}
			return tx.ProtectGroupEvidence(first, "hold", "cost-owner", true)
		}); err != nil {
			t.Fatal(err)
		}
		req := settlement(uint64(n), "cost-settlement", s.Incarnation())
		req.Epoch = layoutEpoch
		if _, err := s.Settle(layoutSensor, req); err != nil {
			t.Fatal(err)
		}
		now = now.Add(2 * time.Second)
		if err := sealTestEvidenceGroups(s); err != nil {
			t.Fatal(err)
		}
		now = now.Add(4 * time.Second)
		cost, err := s.UpdateCost(func(tx *Tx) error {
			out, err := tx.RetireEvidenceGroup(gid, func(*Tx) error { return nil })
			if out.Raw != uint64(n) || out.Derived != uint64(n) {
				t.Fatal(out, err)
			}
			if tx.PutsIn("deletion_intents") > 0 || tx.PutsIn("deletion_receipts") > 0 {
				t.Fatal("per-record expiry outcomes recreated")
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		pre := s.NativeGroupStatistics()
		for _, raw := range []bool{true, false} {
			if err := s.CollectEvidenceGroup(context.Background(), gid, raw, func(*Tx) error { return nil }); err != nil {
				t.Fatal(err)
			}
		}
		post := s.NativeGroupStatistics()
		if len(envelopeOf(t, s, first)) == 0 {
			t.Fatal("protected exception lost")
		}
		var remaining int
		if err := s.View(func(tx *Tx) error {
			return tx.ForEach(bucketRecords, "", "", func(string, []byte) error { remaining++; return nil })
		}); err != nil {
			t.Fatal(err)
		}
		if remaining != 1 {
			t.Fatal("ordinary identity/index data survived", remaining)
		}
		results = append(results, measured{Members: n, IngestKeys: ingestKeys, Retire: cost, PhysicalNanos: post.PhysicalNanos - pre.PhysicalNanos, PhysicalDrops: post.Drops - pre.Drops})
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	a, b := results[0], results[1]
	if a.Retire.Writes != b.Retire.Writes || a.Retire.Reads != b.Retire.Reads || a.Retire.NativeGroups != b.Retire.NativeGroups {
		t.Fatalf("retirement work grew with ordinary membership: %+v %+v", a, b)
	}
	for _, r := range results {
		if r.PhysicalDrops != 2 {
			t.Fatal("physical collection omitted", r)
		}
		data, _ := json.Marshal(r)
		t.Log(string(data))
	}
}
