package retention_test

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// TestHTTPGroupLookupCostAtPopulation measures what an exact lookup costs as
// the number of live HTTP evidence groups grows to the most the configured
// slots can hold. It is a measurement, not a pass/fail gate, and runs only
// when asked for (SENTRY_E11_LOOKUP_COST=1): the admitting transaction probes
// every live group for a new exchange's record and transaction key, a
// handle or tombstone lookup probes the groups that could hold it, and each
// time-range read first lists the group descriptors.
//
// An HTTP group takes three slots (derived, raw, tombstones), the store keeps
// eight in reserve and journal history takes slots of its own, so the test
// grows the population until admission reports the catalog full and measures
// there as well: that is the largest population these slots can hold.
// SENTRY_E11_LOOKUP_SLOTS chooses the slots (default 256, as the workload
// benchmark configures) and SENTRY_E11_LOOKUP_MEMBERS the members per group.
func TestHTTPGroupLookupCostAtPopulation(t *testing.T) {
	if os.Getenv("SENTRY_E11_LOOKUP_COST") != "1" {
		t.Skip("set SENTRY_E11_LOOKUP_COST=1 to measure")
	}
	slots, members := 256, 50
	if v, err := strconv.Atoi(os.Getenv("SENTRY_E11_LOOKUP_SLOTS")); err == nil && v > 0 {
		slots = v
	}
	if v, err := strconv.Atoi(os.Getenv("SENTRY_E11_LOOKUP_MEMBERS")); err == nil && v > 0 {
		members = v
	}
	limit := (slots - 8) / 3
	// Periods just longer than the test's clock travel (one bucket for each
	// group), so nothing retires and the configuration is one the store
	// accepts for this many slots.
	period := int64(limit+2) * 10
	f := newHTTPLifecycleSlots(t, period, period, slots)
	var first, last string
	groups := 0
	// tryAdmit is commitComposed that reports a full catalog instead of
	// failing the test: that is how the measurement finds the largest
	// population these slots really hold (journal history takes slots too).
	tryAdmit := func() (string, error) {
		e := f.e
		body := []byte(fmt.Sprintf("lookup body %d", e.seq+1))
		rec := record(e.binding, e.epoch, e.seq+1, e.now(), fmt.Sprintf("/api/items/%d", e.seq+1), body)
		res, err := e.st.CommitRecordsWithInline(e.binding, []*contract.ProducerRecord{rec},
			[]store.InlineBlob{{Epoch: e.epoch, Seq: e.seq + 1, Part: contract.PartRequestBody, SHA256: sum(body), Data: body}}, []int{0}, e.ing.Project)
		if err == nil && len(res) == 1 {
			err = res[0].Err
		}
		if err != nil {
			return "", err
		}
		e.seq++
		return res[0].Receipt.EvidenceID, nil
	}
	full := false
	grow := func(to int) {
		for groups < to && !full {
			var ids []string
			for range members {
				id, err := tryAdmit()
				if err != nil {
					if len(ids) != 0 {
						t.Fatalf("admission failed inside a group: %v", err)
					}
					t.Logf("the catalog is full at %d live HTTP groups (%d slots): %v", groups, slots, err)
					full = true
					return
				}
				ids = append(ids, id)
			}
			if first == "" {
				first = ids[0]
			}
			last = ids[len(ids)-1]
			g := f.group(last)
			if g == nil || g.Kind != store.GroupKindHTTP {
				// store.MaxLiveHTTPGroups, which was set from this
				// measurement: the store opens no further HTTP group.
				t.Logf("the store keeps further exchanges ordinary at %d live HTTP groups", groups)
				full = true
				return
			}
			groups++
			f.e.advance(time.Duration(f.cfg.BucketSeconds) * time.Second)
		}
	}
	const rounds = 200
	measure := func(name string, fn func(tx *store.Tx, i int) error) {
		t.Helper()
		samples := make([]time.Duration, 0, rounds)
		reads := f.e.st.BackendReads()
		for i := range rounds {
			started := time.Now()
			if err := f.e.st.View(func(tx *store.Tx) error { return fn(tx, i) }); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			samples = append(samples, time.Since(started))
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		var sum time.Duration
		for _, d := range samples {
			sum += d
		}
		t.Logf("groups=%d members=%d lookup=%s mean=%s p50=%s p95=%s max=%s catalog_reads_per_lookup=%.1f",
			groups, members, name, (sum / rounds).Round(time.Microsecond), samples[rounds/2].Round(time.Microsecond), samples[rounds*95/100].Round(time.Microsecond), samples[rounds-1].Round(time.Microsecond),
			float64(f.e.st.BackendReads()-reads)/rounds)
	}
	measured := 0
	for _, n := range []int{1, 8, 24, 48, 96, 192, 384, 768, limit} {
		if n > limit {
			continue
		}
		grow(n)
		if groups == measured {
			break
		}
		measured = groups
		var live int
		if err := f.e.st.View(func(tx *store.Tx) error {
			after := ""
			for {
				page, err := tx.EvidenceGroups(after, 256)
				if err != nil {
					return err
				}
				for _, g := range page {
					if g.Kind == store.GroupKindHTTP && g.DerivedRetiredAt == nil {
						live++
					}
				}
				if len(page) < 256 {
					return nil
				}
				after = page[len(page)-1].ID
			}
		}); err != nil {
			t.Fatal(err)
		}
		if live != groups {
			t.Fatalf("%d live HTTP groups, built %d", live, groups)
		}
		// An empty transaction, to subtract the cost of having one at all.
		measure("empty_transaction", func(*store.Tx, int) error { return nil })
		measure("observation_hit_oldest_group", func(tx *store.Tx, _ int) error {
			_, found, err := tx.Observation(first)
			if err == nil && !found {
				err = fmt.Errorf("oldest exchange not found")
			}
			return err
		})
		measure("observation_hit_newest_group", func(tx *store.Tx, _ int) error {
			_, found, err := tx.Observation(last)
			if err == nil && !found {
				err = fmt.Errorf("newest exchange not found")
			}
			return err
		})
		measure("observation_miss", func(tx *store.Tx, i int) error {
			_, found, err := tx.Observation(fmt.Sprintf("ev_absent_%d_%d", groups, i))
			if err == nil && found {
				err = fmt.Errorf("absent exchange found")
			}
			return err
		})
		measure("transaction_miss", func(tx *store.Tx, i int) error {
			e, err := tx.Transaction("demo-web", fmt.Sprintf("req-absent-%d-%d", groups, i))
			if err == nil && e != nil {
				err = fmt.Errorf("absent transaction found")
			}
			return err
		})
		measure("handle_miss", func(tx *store.Tx, i int) error {
			raw, err := tx.GroupHandle(fmt.Sprintf("mh_absent_%d_%d", groups, i))
			if err == nil && raw != nil {
				err = fmt.Errorf("absent handle found")
			}
			return err
		})
		measure("tombstone_miss", func(tx *store.Tx, i int) error {
			tomb, err := tx.RecordTombstone(fmt.Sprintf("ev_absent_t_%d_%d", groups, i))
			if err == nil && tomb != nil {
				err = fmt.Errorf("absent tombstone found")
			}
			return err
		})
		measure("group_descriptor_listing", func(tx *store.Tx, _ int) error {
			after := ""
			for {
				page, err := tx.EvidenceGroups(after, 256)
				if err != nil || len(page) < 256 {
					return err
				}
				after = page[len(page)-1].ID
			}
		})
		// One whole admission of a new exchange at this population (its
		// duplicate checks probe every live group). It joins the newest
		// group's bucket or opens the next one; either way it is counted.
		if full {
			break
		}
		const admissions = 20
		f.e.advance(-time.Duration(f.cfg.BucketSeconds) * time.Second / 2)
		started := time.Now()
		for range admissions {
			if _, err := tryAdmit(); err != nil {
				t.Fatal(err)
			}
		}
		f.e.advance(time.Duration(f.cfg.BucketSeconds) * time.Second / 2)
		t.Logf("groups=%d members=%d admission_mean=%s (one exchange per transaction, %d exchanges)", groups, members, (time.Since(started) / admissions).Round(time.Microsecond), admissions)
	}
}
