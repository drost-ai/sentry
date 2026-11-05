package retention_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/jackc/pgx/v5"
)

const refPrefix = "\x02receipt\x00"

func referenceFixture(t *testing.T, n int, paired, fragmented bool) (*env, []string, *retention.Metadata) {
	t.Helper()
	e, ids := terminalFixture(t, n, true)
	if !paired {
		legacyCatalogOutcomes(t, e, ids)
	}
	if fragmented {
		if err := e.st.Update(func(tx *store.Tx) error {
			for i, id := range ids {
				if i%2 == 0 {
					if err := tx.ProtectEvidence("assessment", "fragmented-reference", e.binding.Target, []string{id}); err != nil {
						return err
					}
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 6)
	e.advance(61 * time.Second)
	want := uint64(n * 2)
	if fragmented {
		want = uint64(n)
	}
	for i := 0; i < 32; i++ {
		retention.SetMetadataBatchForTest(m, 256)
		st, err := m.Step()
		if err != nil {
			t.Fatal(err)
		}
		if st.CompactedOutcomes == want {
			break
		}
	}
	st, err := m.Stats()
	if err != nil || st.CompactedOutcomes != want {
		t.Fatalf("reference fixture incomplete %+v %v", st, err)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
	return e, ids, m
}

type refScanProbe struct {
	armed atomic.Bool
	allow atomic.Bool
	scans atomic.Int64
}
type refScanBackend struct {
	catalog.Backend
	p *refScanProbe
}
type refScanTx struct {
	catalog.Tx
	p *refScanProbe
}

func (t refScanTx) Scan(b string, o catalog.ScanOptions, f func([]byte, []byte) error) error {
	if t.p.armed.Load() && b == "deletion_receipt_ranges" {
		t.p.scans.Add(1)
		if !t.p.allow.Load() {
			return fmt.Errorf("searched receipt ranges despite direct references")
		}
	}
	return t.Tx.Scan(b, o, f)
}
func (t refScanTx) GetMany(b string, ks [][]byte) (map[string][]byte, error) {
	if r, ok := t.Tx.(catalog.BatchReader); ok {
		return r.GetMany(b, ks)
	}
	out := map[string][]byte{}
	for _, k := range ks {
		v, err := t.Tx.Get(b, k)
		if err != nil {
			return nil, err
		}
		if v != nil {
			out[string(k)] = v
		}
	}
	return out, nil
}
func (t refScanTx) WriteBatch(b catalog.Batch) error {
	if w, ok := t.Tx.(catalog.BatchWriter); ok {
		return w.WriteBatch(b)
	}
	for i := range b.PutKeys {
		if err := t.Tx.Put(b.PutBuckets[i], b.PutKeys[i], b.PutValues[i]); err != nil {
			return err
		}
	}
	for i := range b.DeleteKeys {
		if err := t.Tx.Delete(b.DeleteBuckets[i], b.DeleteKeys[i]); err != nil {
			return err
		}
	}
	for i := range b.CounterBuckets {
		if err := t.Tx.SetCounter(b.CounterBuckets[i], b.CounterValues[i]); err != nil {
			return err
		}
	}
	return nil
}
func (b *refScanBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.Update(ctx, func(tx catalog.Tx) error { return fn(refScanTx{tx, b.p}) })
}
func (b *refScanBackend) View(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.View(ctx, func(tx catalog.Tx) error { return fn(refScanTx{tx, b.p}) })
}

func TestDirectReceiptReferencesAvoidFragmentedRangeSearches(t *testing.T) {
	for _, paired := range []bool{false, true} {
		t.Run(fmt.Sprintf("paired=%v", paired), func(t *testing.T) {
			e, ids, m := referenceFixture(t, 64, paired, true)
			if e.dsn == "" {
				t.Skip("read-shape verification uses real PostgreSQL")
			}
			probe := &refScanProbe{}
			e.wrapCatalog = func(b catalog.Backend) catalog.Backend { return &refScanBackend{b, probe} }
			e.reopen()
			cfg := m.Config()
			cfg.Tombstones.LookupSeconds = 60
			m = terminalService(t, e, cfg)
			before := e.st.BackendReads()
			probe.armed.Store(true)
			st, err := m.Step()
			probe.armed.Store(false)
			if err != nil || st.Tombstones != 32 {
				t.Fatalf("direct cleanup %+v %v", st, err)
			}
			t.Logf("32 fragmented tombstones, %d backend reads, %d range searches", e.st.BackendReads()-before, probe.scans.Load())
			if err := e.st.View(func(tx *store.Tx) error {
				for i, id := range ids {
					rec, err := tx.MetadataRecord(id)
					if err != nil {
						return err
					}
					if rec.Found != (i%2 == 0) {
						t.Fatalf("protected membership changed at%d", i)
					}
					if i%2 != 0 {
						for _, phase := range []string{retention.KindRaw, retention.KindDerived} {
							if tx.GetRaw("deletion_intent_of", phase+"\x00"+id) != nil {
								t.Fatal("retired reference survived")
							}
						}
					}
				}
				return retention.CheckMetadata(tx)
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDirectReceiptReferencesFallbackForLegacyMissingAliases(t *testing.T) {
	e, ids, m := referenceFixture(t, 8, false, false)
	if err := e.st.Update(func(tx *store.Tx) error {
		for i, id := range ids {
			if i%2 == 0 {
				for _, phase := range []string{retention.KindRaw, retention.KindDerived} {
					if err := tx.Delete("deletion_intent_of", phase+"\x00"+id); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.reopen()
	cfg := m.Config()
	cfg.Tombstones.LookupSeconds = 60
	m = terminalService(t, e, cfg)
	if st := metadataSteps(t, m, 8); st.Tombstones != 8 {
		t.Fatalf("legacy/direct mixed cleanup %+v", st)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
}

func TestDirectReceiptReferenceCorruptionRefusesRemoval(t *testing.T) {
	for _, mode := range []string{"missing_receipt", "wrong_phase", "foreign_scope", "missing_index", "altered_index", "unknown_version", "malformed", "missing_record"} {
		t.Run(mode, func(t *testing.T) {
			e, ids, m := referenceFixture(t, 2, false, false)
			id := ids[1]
			var rawReceipt contract.DeletionReceipt
			var rawRef, derivedRef []byte
			if err := e.st.View(func(tx *store.Tx) error {
				rawRef = append([]byte(nil), tx.GetRaw("deletion_intent_of", retention.KindRaw+"\x00"+id)...)
				derivedRef = append([]byte(nil), tx.GetRaw("deletion_intent_of", retention.KindDerived+"\x00"+id)...)
				if !strings.HasPrefix(string(rawRef), refPrefix) {
					t.Fatal("fixture has no direct reference")
				}
				_, err := tx.Get("deletion_receipts", string(rawRef[len(refPrefix):]), &rawReceipt)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := e.st.Update(func(tx *store.Tx) error {
				alias := retention.KindRaw + "\x00" + id
				key := receiptIndexKey(rawReceipt, rawReceipt.Runs[0])
				switch mode {
				case "missing_receipt":
					return tx.Delete("deletion_receipts", rawReceipt.ReceiptID)
				case "wrong_phase":
					return tx.PutRaw("deletion_intent_of", alias, derivedRef)
				case "foreign_scope":
					r := rawReceipt
					r.Target, r.ReceiptID = "other-target", ""
					encoded, _ := json.Marshal(r)
					sum := sha256.Sum256(encoded)
					r.ReceiptID = "dr1_" + hex.EncodeToString(sum[:])
					if err := tx.Put("deletion_receipts", r.ReceiptID, r); err != nil {
						return err
					}
					for _, run := range r.Runs {
						if err := tx.Put("deletion_receipt_ranges", receiptIndexKey(r, run), map[string]any{"receipt_id": r.ReceiptID, "to_sequence": run.To}); err != nil {
							return err
						}
					}
					if err := tx.PutRaw("deletion_receipt_expiry", store.TimeKey(r.LastOutcomeAt)+"\x00"+r.ReceiptID, []byte(r.ReceiptID)); err != nil {
						return err
					}
					return tx.PutRaw("deletion_intent_of", alias, []byte(refPrefix+r.ReceiptID))
				case "missing_index":
					return tx.Delete("deletion_receipt_ranges", key)
				case "altered_index":
					return tx.Put("deletion_receipt_ranges", key, map[string]any{"receipt_id": rawReceipt.ReceiptID, "to_sequence": rawReceipt.Runs[0].To + 1})
				case "unknown_version":
					return tx.PutRaw("deletion_intent_of", alias, []byte("\x02future\x00"+rawReceipt.ReceiptID))
				case "malformed":
					return tx.PutRaw("deletion_intent_of", alias, []byte(refPrefix+"bad"))
				case "missing_record":
					return tx.Delete("records", id)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := e.st.View(retention.CheckMetadata); err == nil {
				t.Fatal("validator accepted corrupt receipt reference")
			}
			cfg := m.Config()
			cfg.Tombstones.LookupSeconds = 60
			m = terminalService(t, e, cfg)
			before, _ := m.Stats()
			if _, err := m.Step(); err == nil {
				t.Fatal("corrupt reference permitted tombstone removal")
			}
			after, _ := m.Stats()
			if after.Tombstones != before.Tombstones {
				t.Fatal("failed transaction published tombstone progress")
			}
			for _, checkID := range ids {
				if mode == "missing_record" && checkID == id {
					continue
				}
				if !terminalPresent(t, e, checkID) {
					t.Fatal("failed cleanup removed an earlier member")
				}
			}
		})
	}
}

func TestDirectReferenceCannotTurnCancelledHistoryIntoDone(t *testing.T) {
	e, ids, m := referenceFixture(t, 1, false, false)
	id := ids[0]
	rs := receipts(t, e)
	r := rs[0]
	r.Outcome = contract.IntentCancelled
	r.ReceiptID = ""
	raw, _ := json.Marshal(r)
	// A structurally valid cancelled receipt still must never serve as a done proof.
	sum := sha256.Sum256(raw)
	r.ReceiptID = "dr1_" + hex.EncodeToString(sum[:])
	if err := e.st.Update(func(tx *store.Tx) error {
		if err := tx.Put("deletion_receipts", r.ReceiptID, r); err != nil {
			return err
		}
		if err := tx.Put("deletion_receipt_ranges", receiptIndexKey(r, r.Runs[0]), map[string]any{"receipt_id": r.ReceiptID, "to_sequence": r.Runs[0].To}); err != nil {
			return err
		}
		if err := tx.PutRaw("deletion_receipt_expiry", store.TimeKey(r.LastOutcomeAt)+"\x00"+r.ReceiptID, []byte(r.ReceiptID)); err != nil {
			return err
		}
		return tx.PutRaw("deletion_intent_of", r.Phase+"\x00"+id, []byte(refPrefix+r.ReceiptID))
	}); err != nil {
		t.Fatal(err)
	}
	cfg := m.Config()
	cfg.Tombstones.LookupSeconds = 60
	m = terminalService(t, e, cfg)
	if _, err := m.Step(); err == nil || !terminalPresent(t, e, id) {
		t.Fatalf("cancelled history accepted as deletion proof: %v", err)
	}
}

func TestDirectReferencesReduceFragmentedCleanupReads(t *testing.T) {
	reads := map[bool]uint64{}
	for _, legacy := range []bool{false, true} {
		e, ids, m := referenceFixture(t, 64, false, true)
		if e.dsn == "" {
			t.Skip("PostgreSQL read comparison")
		}
		if legacy {
			if err := e.st.Update(func(tx *store.Tx) error {
				for i, id := range ids {
					if i%2 == 1 {
						for _, phase := range []string{retention.KindRaw, retention.KindDerived} {
							if err := tx.Delete("deletion_intent_of", phase+"\x00"+id); err != nil {
								return err
							}
						}
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		cfg := m.Config()
		cfg.Tombstones.LookupSeconds = 60
		m = terminalService(t, e, cfg)
		retention.SetMetadataBatchForTest(m, 256)
		before := e.st.BackendReads()
		st, err := m.Step()
		reads[legacy] = e.st.BackendReads() - before
		if err != nil || st.Tombstones != 32 {
			t.Fatalf("legacy=%v cleanup %+v %v", legacy, st, err)
		}
		if err := e.st.View(retention.CheckMetadata); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("32 fragmented tombstones: direct%d reads, legacy%d", reads[false], reads[true])
	if reads[false] >= reads[true] {
		t.Fatalf("direct references did not reduce searches: %v", reads)
	}
}

func TestDirectReferenceRetryRevalidatesProofAndPublishesOnce(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(fmt.Sprintf("corrupt=%v", corrupt), func(t *testing.T) {
			e, ids, m := referenceFixture(t, 2, false, false)
			if e.database == nil {
				t.Skip("real PostgreSQL commit retry")
			}
			cfg := m.Config()
			cfg.Tombstones.LookupSeconds = 60
			m = terminalService(t, e, cfg)
			var rid string
			if err := e.st.View(func(tx *store.Tx) error {
				v := tx.GetRaw("deletion_intent_of", retention.KindRaw+"\x00"+ids[0])
				rid = string(v[len(refPrefix):])
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			probe := e.database.FailCommitOnce(t, "sentry_ret", "metadata_lifecycle", []byte("stats"), func(ctx context.Context, c *pgx.Conn) error {
				if !corrupt {
					return nil
				}
				// Deliberate storage-corruption injection between aborted attempts;
				// no application path is permitted to mutate immutable receipts.
				_, err := c.Exec(ctx, "UPDATE sentry_ret.catalog_entries SET value=$1 WHERE bucket=$2 AND key=$3", []byte("{"), "deletion_receipts", []byte(rid))
				return err
			})
			before, _ := m.Stats()
			got, err := m.Step()
			probe.Wait(t)
			if corrupt {
				if err == nil {
					t.Fatal("retry reused proof from an aborted snapshot")
				}
				after, _ := m.Stats()
				if after.Tombstones != before.Tombstones {
					t.Fatal("aborted retirement was published")
				}
				for _, id := range ids {
					if !terminalPresent(t, e, id) {
						t.Fatal("failed retry removed metadata")
					}
				}
			} else if err != nil || got.Tombstones != 2 {
				t.Fatalf("retry did not publish exactly once: %+v %v", got, err)
			}
		})
	}
}
