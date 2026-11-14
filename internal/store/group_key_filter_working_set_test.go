package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

// This is a representation/cache replay, not PostgreSQL or throughput evidence.
// The source census has NO actual filter heads. This treatment deliberately
// builds complete synthetic published filters at its eligible cardinalities.
func TestAgedKeyFilterWorkingSetFitsUnchangedCache(t *testing.T) {
	raw, err := os.ReadFile("testdata/aged_key_filter_counts.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Descriptors []struct {
			Members  uint64 `json:"members"`
			Eligible bool   `json:"prepare_eligible_from_logical_descriptor"`
		} `json:"descriptors"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	var counts []uint64
	for _, d := range fixture.Descriptors {
		if d.Eligible {
			counts = append(counts, d.Members)
		}
	}
	if len(counts) != 156 {
		t.Fatal("observed population changed", len(counts))
	}
	oldSize := func(n uint64) int {
		size := 256
		for size < keyFilterMaxBytes && uint64(size) < min(n, 1000000)*16 {
			size *= 2
		}
		return size
	}
	type result struct {
		Bytes, Members                                              uint64
		ColdMisses, RepeatMisses                                    uint64
		CandidateChecks, FalsePositiveCandidates, FalsePositiveKeys uint64
	}
	replay := func(size func(uint64) int) result {
		r := result{}
		var bitmaps [][]byte
		var digests []string
		for index, n := range counts {
			bitmap := make([]byte, size(n))
			for seq := uint64(0); seq < n; seq++ {
				for _, pos := range keyFilterPositions([]byte(fmt.Sprintf("synthetic-group/%d/member/%d", index, seq))) {
					bit := pos % uint64(len(bitmap)*8)
					bitmap[bit/8] |= 1 << uint(bit%8)
				}
			}
			for seq := uint64(0); seq < n; seq++ {
				if !keyFilterContains(bitmap, keyFilterPositions([]byte(fmt.Sprintf("synthetic-group/%d/member/%d", index, seq)))) {
					t.Fatal("sizing introduced a false negative", index, seq)
				}
			}
			sum := sha256.Sum256(bitmap)
			bitmaps = append(bitmaps, bitmap)
			digests = append(digests, hex.EncodeToString(sum[:]))
			r.Bytes += uint64(len(bitmap))
			r.Members += n
		}
		cache := &keyFilterRuntime{}
		var queries [][4]uint64
		for i := 0; i < 384*64; i++ {
			queries = append(queries, keyFilterPositions([]byte(fmt.Sprintf("synthetic-not-a-member/%d", i))))
		}
		for pass := 0; pass < 3; pass++ {
			before := cache.misses.Load()
			for i, digest := range digests {
				bitmap := cache.get(digest)
				if bitmap == nil {
					bitmap = bitmaps[i]
					cache.put(digest, bitmap)
				}
				for batch := 0; batch < len(queries); batch += 384 {
					maybe := false
					for _, key := range queries[batch : batch+384] {
						r.CandidateChecks++
						if keyFilterContains(bitmap, key) {
							r.FalsePositiveKeys++
							maybe = true
						}
					}
					if maybe {
						r.FalsePositiveCandidates++
					}
				}
			}
			if pass == 0 {
				r.ColdMisses = cache.misses.Load() - before
			} else {
				r.RepeatMisses += cache.misses.Load() - before
			}
			if cache.bytes > keyFilterCacheBytes || len(cache.cache) > 4096 {
				t.Fatal("cache budget exceeded")
			}
		}
		return r
	}
	old, current := replay(oldSize), replay(groupKeyFilterBytes)
	t.Logf("scope=synthetic-complete-filter-cache-only cache_bytes=%d old=%+v current=%+v; false positives require exact fallback, not membership acceptance", keyFilterCacheBytes, old, current)
	if old.Bytes <= keyFilterCacheBytes || old.RepeatMisses == 0 {
		t.Fatal("old aged thrash control was not reproduced", old)
	}
	if current.Bytes > keyFilterCacheBytes || current.RepeatMisses != 0 || current.Members != old.Members {
		t.Fatal("full observed-cardinality treatment cannot remain resident under unchanged budget", current)
	}
}

func TestCertifiedFalsePositiveStillRequiresExactLookup(t *testing.T) {
	s, group, ids := sealedMembershipFixture(t, 3)
	if err := s.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	p, err := s.PrepareGroupKeyFilter(context.Background(), group)
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	for i := range p.bitmap {
		p.bitmap[i] = 0xff
	} // Deliberately all false positives.
	sum := sha256.Sum256(p.bitmap)
	p.head.Digest = hex.EncodeToString(sum[:])
	if err := s.PublishGroupKeyFilter(p, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	missing := (contract.EvidenceIdentity{Installation: testInstallation, Target: layoutSensor.Target, Producer: layoutSensor.Producer, Epoch: layoutEpoch, Sequence: 999999}).EvidenceID()
	before := s.GroupKeyRoutingStatistics()
	if err := s.View(func(tx *Tx) error {
		values, err := tx.getGroupedValues(bucketRecords, [][]byte{[]byte(missing), []byte(ids[0])})
		if err != nil {
			return err
		}
		if len(values) != 1 || values[ids[0]].Value == nil {
			t.Fatal("Bloom positive substituted for exact evidence", len(values))
		}
		if _, found := values[missing]; found {
			t.Fatal("false positive became a stored record")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	after := s.GroupKeyRoutingStatistics()
	if after.Candidates <= before.Candidates {
		t.Fatal("exact fallback was not exercised")
	}
}

func TestCertifiedFilterRebuildsOldGeometryWithoutChangingAuthority(t *testing.T) {
	s, group, ids := sealedMembershipFixture(t, 257)
	if err := s.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	p, err := s.PrepareGroupKeyFilter(context.Background(), group)
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	// Exact old16B/member representation, built from this real group's keys.
	p.bitmap = make([]byte, 8192)
	for _, id := range ids {
		for _, pos := range keyFilterPositions([]byte(id)) {
			bit := pos % uint64(len(p.bitmap)*8)
			p.bitmap[bit/8] |= 1 << uint(bit%8)
		}
	}
	p.head.Bytes = len(p.bitmap)
	sum := sha256.Sum256(p.bitmap)
	p.head.Digest = hex.EncodeToString(sum[:])
	if err := s.PublishGroupKeyFilter(p, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	// Compatible older larger heads must remain fully readable before repair.
	if err := s.View(func(tx *Tx) error {
		for _, id := range ids {
			values, err := tx.getGroupedValues(bucketRecords, [][]byte{[]byte(id)})
			if err != nil {
				return err
			}
			if len(values) != 1 {
				t.Fatal("old valid geometry hid existing evidence before rebuild", id)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	q, err := s.PrepareGroupKeyFilter(context.Background(), group)
	if err != nil || q == nil {
		t.Fatal("valid old geometry was never scheduled for bounded rebuild", err)
	}
	if q.head.Bytes >= p.head.Bytes || q.head.Revision != p.head.Revision || q.head.Keys != p.head.Keys {
		t.Fatal("rebuild changed authority or did not shrink", p.head, q.head)
	}
	if err := s.PublishGroupKeyFilter(q, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if again, err := s.PrepareGroupKeyFilter(context.Background(), group); err != nil || again != nil {
		t.Fatal("current geometry continually scheduled another rebuild", err)
	}
	if err := s.View(func(tx *Tx) error {
		for _, id := range ids {
			v, err := tx.getGroupedValues(bucketRecords, [][]byte{[]byte(id)})
			if err != nil {
				return err
			}
			if len(v) != 1 {
				t.Fatal("rebuild hid real evidence", id)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Existing scope changes still reject a prepared certificate.
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_filter_geometry"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PublishGroupKeyFilter(q, func(*Tx) error { return nil }); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("old scope certificate survived restore", err)
	}
}
