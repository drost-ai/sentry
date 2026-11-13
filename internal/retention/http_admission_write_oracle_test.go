package retention_test

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/store"
)

// E11 cost oracle, part two: the write path of admission. Grouping does not
// change what an HTTP commit computes or reads (epoch, staging, projection,
// journal); it changes where the exchange's rows are written: a native group
// slot instead of the ordinary catalog relation. This writes the same
// HTTP-shaped row set (fourteen derived rows, an envelope and two 4096-byte
// bodies an exchange) both ways, at several commit sizes, and reports writer
// time an exchange. Random values, so compression cannot flatter either side.
// It asserts nothing about cost; the numbers are evidence for a decision.
func TestHTTPShapedAdmissionWritePathOracle(t *testing.T) {
	if os.Getenv("SENTRY_E11_COST_ORACLE") != "1" {
		t.Skip("explicit E11 cost oracle")
	}
	type row struct {
		bucket, suffix string
		size           int
		raw            bool
	}
	shape := []row{
		{"records", "", 600, false}, {"custody", "", 400, false}, {"custody_pending", "", 100, false},
		{"sensor_observations", "", 1200, false}, {"sensor_by_time", "t", 0, false},
		{"sensor_index", "f", 500, false}, {"sensor_index", "b1", 300, false}, {"sensor_index", "b2", 300, false},
		{"sensor_index", "d1", 64, false}, {"sensor_index", "d2", 64, false}, {"sensor_index", "x", 400, false},
		{"sensor_index", "o1", 100, false}, {"sensor_index", "o2", 100, false}, {"sensor_index", "h1", 150, false},
		{"record_envelopes", "", 1500, true}, {"record_envelopes", "p1", 4200, true}, {"record_envelopes", "p2", 4200, true},
	}
	type result struct {
		Catalog                 string
		Mode                    string
		ExchangesPerCommit      int
		Exchanges               int
		WriterMicrosPerExchange float64
		KeysPerExchange         float64
		Commits                 uint64
	}
	var results []result
	const exchanges = 2048
	for _, per := range []int{2, 16, 64} {
		for _, mode := range []string{"ordinary", "grouped", "ordinary", "grouped"} {
			e := newEnv(t)
			e.journal = store.JournalLimits{RetainSeconds: 600}
			e.reopen()
			cfg := store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20, ArchiveMaxRecords: 4096}
			if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
				t.Fatal(err)
			}
			if mode == "grouped" {
				if err := e.st.Update(func(tx *store.Tx) error {
					if err := tx.CreateCatalogGroup("eg_00000000000e11aa_d"); err != nil {
						return err
					}
					if err := tx.CreateCatalogGroup("eg_00000000000e11aa_r"); err != nil {
						return err
					}
					// A group is created with its first write.
					restore, err := tx.RouteGroup("eg_00000000000e11aa_d", "records")
					if err != nil {
						return err
					}
					defer restore()
					if err := tx.PutRaw("records", "seed", []byte("{}")); err != nil {
						return err
					}
					restoreRaw, err := tx.RouteGroup("eg_00000000000e11aa_r", "record_envelopes")
					if err != nil {
						return err
					}
					defer restoreRaw()
					return tx.PutRaw("record_envelopes", "seed", []byte("{}"))
				}); err != nil {
					t.Fatal(err)
				}
			}
			values := make([][]byte, len(shape))
			cost := measureResourcePhase(t, e.st, func() error {
				for done := 0; done < exchanges; done += per {
					ids := make([]string, per)
					for i := range ids {
						var b [20]byte
						rand.Read(b[:])
						ids[i] = "ev_" + hex.EncodeToString(b[:])
					}
					for i, r := range shape {
						values[i] = make([]byte, r.size)
						rand.Read(values[i])
					}
					if err := e.st.Update(func(tx *store.Tx) error {
						if mode == "grouped" {
							restore, err := tx.RouteGroup("eg_00000000000e11aa_d", "records", "custody", "custody_pending", "sensor_observations", "sensor_by_time", "sensor_index")
							if err != nil {
								return err
							}
							defer restore()
							restoreRaw, err := tx.RouteGroup("eg_00000000000e11aa_r", "record_envelopes")
							if err != nil {
								return err
							}
							defer restoreRaw()
						}
						for _, id := range ids {
							for i, r := range shape {
								var err error
								if mode == "grouped" {
									err = tx.PutRaw(r.bucket, id+r.suffix, values[i])
								} else {
									err = tx.PutLegacyRaw(r.bucket, id+r.suffix, values[i])
								}
								if err != nil {
									return err
								}
							}
						}
						return nil
					}); err != nil {
						return err
					}
				}
				return nil
			})
			results = append(results, result{Catalog: e.st.Catalog().Kind, Mode: mode, ExchangesPerCommit: per, Exchanges: exchanges,
				WriterMicrosPerExchange: float64(cost.WriterNanos) / 1e3 / exchanges, KeysPerExchange: float64(cost.Keys) / exchanges, Commits: cost.Commits})
			t.Logf("%s %s %d/commit: %.0f us writer an exchange, %.1f keys", e.st.Catalog().Kind, mode, per, float64(cost.WriterNanos)/1e3/exchanges, float64(cost.Keys)/exchanges)
			e.st.Close()
		}
	}
	raw, _ := json.MarshalIndent(map[string]any{"at": time.Now().UTC(), "results": results}, "", "  ")
	if out := os.Getenv("SENTRY_E11_COST_ORACLE_OUT"); out != "" {
		if err := os.WriteFile(out+".admission.json", raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Println(string(raw))
}
