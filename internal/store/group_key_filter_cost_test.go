package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestCertifiedGroupDiscoveryCostAsLiveGroupsGrow(t *testing.T) {
	type result struct {
		Groups            int
		DiscoveryReads    uint64
		DiscoveryNative   NativeGroupStatistics
		DiscoveryHeldNS   int64
		DiscoveryWallNS   int64
		AdmissionReads    uint64
		AdmissionWrites   uint64
		AdmissionHeldNS   int64
		CertificationKeys uint64
		BitmapCacheBytes  int
		CertificateBytes  int
	}
	var results []result
	for _, n := range []int{8, 128} {
		e := newEnv(t)
		s := e.open(t, nil)
		now := time.Now().UTC()
		s.clock = func() time.Time { return now }
		cfg := testGroupRetention()
		cfg.Slots, cfg.MaxRecords = 512, 1
		if err := s.ConfigureEvidenceGroups(cfg); err != nil {
			t.Fatal(err)
		}
		commitSensor(t, s, 1)
		var records []*contract.SensorRecord
		for i := 2; i <= n; i++ {
			records = append(records, layoutSensorRecord(uint64(i)))
		}
		out, err := s.CommitSensorRecords(layoutSensor, records, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range out {
			if r.Err != nil {
				t.Fatal(r.Err)
			}
		}
		now = now.Add(2 * time.Second)
		for range n/8 + 2 {
			if err := sealTestEvidenceGroups(s); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Update(func(tx *Tx) error {
			var ids []string
			for i := 1; i <= n; i++ {
				ids = append(ids, layoutSensorRecord(uint64(i)).Identity.EvidenceID())
			}
			tx.PrefetchRecordFacts(ids)
			for _, id := range ids {
				if err := tx.PutRelatedRaw("custody", id, bucketRecords, id, []byte("cost custody")); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.EnableGroupKeyRouting(); err != nil {
			t.Fatal(err)
		}
		var groups []EvidenceGroup
		if err := s.View(func(tx *Tx) error { var err error; groups, err = tx.EvidenceGroups("", 256); return err }); err != nil {
			t.Fatal(err)
		}
		if len(groups) != n {
			t.Fatal("fixture did not grow real groups", len(groups), n)
		}
		for _, g := range groups {
			p, err := s.PrepareGroupKeyFilter(context.Background(), g.ID)
			if err != nil || p == nil {
				t.Fatal("uncertified fixture group", g.ID, err)
			}
			if err := s.PublishGroupKeyFilter(p, func(*Tx) error { return nil }); err != nil {
				t.Fatal(err)
			}
		}
		r := result{Groups: n}
		r.CertificationKeys = s.keyFilters.Load().scanned.Load()
		r.BitmapCacheBytes = s.keyFilters.Load().bytes
		if err := s.View(func(tx *Tx) error {
			native, err := tx.nativeGroups()
			if err != nil {
				return err
			}
			states, err := native.Groups(false)
			if err != nil {
				return err
			}
			for _, state := range states {
				r.CertificateBytes += len(state.KeyFilterHead)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for i := range 256 {
			ids = append(ids, layoutSensorRecord(uint64(10000+i)).Identity.EvidenceID())
		}
		reads, native, held := s.BackendReads(), s.NativeGroupStatistics(), s.WriterTime()
		start := time.Now()
		if err := s.Update(func(tx *Tx) error {
			tx.PrefetchRecordFacts(ids)
			tx.Prefetch("custody", ids)
			for _, id := range ids {
				if tx.GetRaw(bucketRecords, id) != nil || tx.GetRaw("custody", id) != nil {
					return fmt.Errorf("invented evidence")
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		after := s.NativeGroupStatistics()
		r.DiscoveryReads, r.DiscoveryHeldNS, r.DiscoveryWallNS = s.BackendReads()-reads, int64(s.WriterTime()-held), int64(time.Since(start))
		r.DiscoveryNative = NativeGroupStatistics{Reads: after.Reads - native.Reads, Writes: after.Writes - native.Writes, Drops: after.Drops - native.Drops}
		if r.DiscoveryNative.Reads != 2 {
			t.Fatalf("certified miss probed physical members: %+v", r)
		}
		records = nil
		for i := 1; i <= 32; i++ {
			records = append(records, layoutSensorRecord(uint64(n+i)))
		}
		reads, writes, held := s.BackendReads(), s.BackendWrites(), s.WriterTime()
		out, err = s.CommitSensorRecords(layoutSensor, records, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range out {
			if v.Err != nil {
				t.Fatal(v.Err)
			}
		}
		r.AdmissionReads, r.AdmissionWrites, r.AdmissionHeldNS = s.BackendReads()-reads, s.BackendWrites()-writes, int64(s.WriterTime()-held)
		results = append(results, r)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := json.Marshal(results)
	t.Log(string(raw))
	if results[1].DiscoveryReads > results[0].DiscoveryReads+1 || results[1].DiscoveryNative.Reads != results[0].DiscoveryNative.Reads || results[1].DiscoveryNative.Writes != 0 {
		t.Fatal("discovery cost grew into member probes", results)
	}
	// CPU/bytes and real admission costs are reported, not assumed constant.
}
