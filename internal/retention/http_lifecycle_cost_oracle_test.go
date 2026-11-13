package retention_test

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/store"
)

// E11 cost oracle, part one: what the ordinary (per-record) lifecycle of an
// HTTP exchange costs the catalog writer, stage by stage, measured the same
// way TestNativeArchiveResourceLifecycleCostGate measures the grouped sensor
// lifecycle. Writer time comes from the store's own counter, so stages do not
// overlap and nothing is double counted. It asserts only that every exchange
// completed each stage; the numbers are evidence for a decision, not a gate.
//
// The fixture's exchange carries one retained 4096-byte body (the reference
// workload retains two), so it understates the ordinary cost.
func TestOrdinaryHTTPLifecycleCostOracle(t *testing.T) {
	if os.Getenv("SENTRY_E11_COST_ORACLE") != "1" {
		t.Skip("explicit E11 cost oracle")
	}
	type result struct {
		Catalog                                  string
		Exchanges                                int
		Admission, Archive, Retirement, Metadata resourcePhaseCost
		WriterMicrosPerExchange                  map[string]float64
		KeysPerExchange                          map[string]float64
		RawExpired, DerivedExpired               uint64
	}
	var results []result
	for _, n := range []int{256, 1024} {
		e := newEnv(t)
		e.journal = store.JournalLimits{RetainSeconds: 600}
		e.reopen()
		// Group retention is configured, as in the reference runtime: ordinary
		// HTTP records coexist with it and keep their per-record lifecycle.
		cfg := store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20, ArchiveMaxRecords: 4096}
		if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
			t.Fatal(err)
		}
		e.apply(e.spec(time.Minute, time.Minute))
		r := result{Catalog: e.st.Catalog().Kind, Exchanges: n}
		var ids []string
		r.Admission = measureResourcePhase(t, e.st, func() error {
			for i := 0; i < n; i++ {
				body := make([]byte, 4096)
				copy(body, fmt.Sprintf("exchange %d of the E11 cost oracle; ", i))
				for j := 48; j < len(body); j++ {
					body[j] = byte('a' + (i+j)%26)
				}
				ids = append(ids, e.commitInline(fmt.Sprintf("/api/items/%d?q=%d", i, i), body))
			}
			return nil
		})
		r.Archive = measureResourcePhase(t, e.st, func() error {
			for range n/256 + 3 {
				e.archiveAll()
			}
			return nil
		})
		for _, id := range ids[:1] {
			if seg := e.segmentOf(id); seg == nil {
				t.Fatal("fixture exchanges were not archived")
			}
		}
		before := e.ret.Stats()
		r.Retirement = measureResourcePhase(t, e.st, func() error {
			for range 6 {
				e.advance(2 * time.Minute)
				e.run()
			}
			return nil
		})
		after := e.ret.Stats()
		r.RawExpired, r.DerivedExpired = after.RawExpired-before.RawExpired, after.DerivedExpired-before.DerivedExpired
		if r.RawExpired != uint64(n) || r.DerivedExpired != uint64(n) {
			t.Fatalf("retirement incomplete: raw %d derived %d of %d", r.RawExpired, r.DerivedExpired, n)
		}
		m := metadataService(t, e, 60)
		r.Metadata = measureResourcePhase(t, e.st, func() error {
			for range 4 {
				e.advance(2 * time.Minute)
				metadataSteps(t, m, 16)
			}
			return nil
		})
		r.WriterMicrosPerExchange, r.KeysPerExchange = map[string]float64{}, map[string]float64{}
		total, keys := 0.0, 0.0
		for name, c := range map[string]resourcePhaseCost{"admission": r.Admission, "archive": r.Archive, "retirement": r.Retirement, "metadata": r.Metadata} {
			r.WriterMicrosPerExchange[name] = float64(c.WriterNanos) / 1e3 / float64(n)
			r.KeysPerExchange[name] = float64(c.Keys) / float64(n)
			total += r.WriterMicrosPerExchange[name]
			keys += r.KeysPerExchange[name]
		}
		r.WriterMicrosPerExchange["total"], r.KeysPerExchange["total"] = total, keys
		results = append(results, r)
	}
	out, _ := json.MarshalIndent(results, "", " ")
	t.Logf("%s", out)
	if path := os.Getenv("SENTRY_E11_COST_ORACLE_OUT"); path != "" {
		if err := os.WriteFile(path, append(out, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
