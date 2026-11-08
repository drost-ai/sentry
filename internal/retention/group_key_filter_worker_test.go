package retention_test

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/drost-ai/sentry/internal/contract"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func TestGroupKeyCertifierRediscoversAfterRestartAndFencesOldWorker(t *testing.T) {
	for _, scenario := range []string{"restart", "takeover"} {
		t.Run(scenario, func(t *testing.T) {
			e := newEnv(t)
			enableResourceHistory(t, e)
			_, _, ids := costSensors(t, e, 1)
			e.advance(2 * time.Second)
			for range 2 {
				if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.SealEvidenceGroups(16); return err }); err != nil {
					t.Fatal(err)
				}
			}
			if err := e.st.EnableGroupKeyRouting(); err != nil {
				t.Fatal(err)
			}
			lease, err := work.Acquire(e.st, "group-key-filters", "old-worker", time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "restart" {
				e.reopen()
				if err := e.st.EnableGroupKeyRouting(); err != nil {
					t.Fatal(err)
				}
			} else {
				e.advance(2 * time.Minute)
			}
			replacement, err := work.Acquire(e.st, "group-key-filters", "replacement-worker", time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.ret.GroupKeyFilterStep(ctx, lease, ""); err == nil {
				t.Fatal("discarded worker published a certificate")
			}
			if stats := e.st.GroupKeyRoutingStatistics(); stats.Published != 0 {
				t.Fatal("discarded worker changed committed certification", stats)
			}
			if _, err := e.ret.GroupKeyFilterStep(ctx, replacement, ""); err != nil {
				t.Fatal(err)
			}
			if stats := e.st.GroupKeyRoutingStatistics(); stats.Published != 1 {
				t.Fatal("startup discovery lost uncertified work", stats)
			}
			if err := e.st.View(func(tx *store.Tx) error {
				facts, err := tx.RecordFacts(ids[0])
				if !facts.Found || !strings.HasPrefix(facts.Group, "eg_") {
					t.Fatal("certifier changed retained evidence", facts)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestJournalCertifierPassesDamagedNativeGroupAndRediscovers(t *testing.T) {
	e := newEnv(t)
	enableResourceHistory(t, e)
	for range 3 {
		if err := e.st.Update(func(tx *store.Tx) error {
			_, err := tx.AppendEvent(contract.Event{Type: "test.control", Target: "demo-web", Data: json.RawMessage(`{}`)})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		e.advance(2 * time.Second)
		for range 2 {
			if err := e.st.Update(func(tx *store.Tx) error { return tx.MaintainJournal(16) }); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := e.st.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	var groups []store.JournalGroup
	if err := e.st.View(func(tx *store.Tx) error { var err error; groups, err = tx.JournalRangeCandidates("", 16); return err }); err != nil || len(groups) != 3 {
		t.Fatal(groups, err)
	}
	key := make([]byte, 8)
	binary.BigEndian.PutUint64(key, 999999)
	if err := e.st.Update(func(tx *store.Tx) error {
		done, err := tx.RouteGroup(groups[0].ID, "journal")
		if err != nil {
			return err
		}
		defer done()
		return tx.PutRaw("journal", string(key), []byte("misplaced"))
	}); err != nil {
		t.Fatal(err)
	}
	lease, err := work.Acquire(e.st, "group-key-filters", "journal-worker", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	after, err := e.ret.JournalKeyRangeStep(ctx, lease, "")
	if !errors.Is(err, store.ErrIntegrity) || after != groups[2].ID {
		t.Fatal("damaged group hid error or starved later groups", after, err)
	}
	if stats := e.st.GroupKeyRoutingStatistics(); stats.JournalPublished != 2 {
		t.Fatal("independent groups not certified", stats)
	}
	// Rotating discovery is repeatable, and a healthy pass never scans native
	// membership or writes a replacement certificate for valid later groups.
	if next, err := e.ret.JournalKeyRangeStep(ctx, lease, after); err != nil || next != "" {
		t.Fatal(next, err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		done, err := tx.RouteGroup(groups[0].ID, "journal")
		if err != nil {
			return err
		}
		defer done()
		return tx.Delete("journal", string(key))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ret.JournalKeyRangeStep(ctx, lease, ""); err != nil {
		t.Fatal(err)
	}
	if stats := e.st.GroupKeyRoutingStatistics(); stats.JournalPublished != 3 {
		t.Fatal("repaired group not rediscovered", stats)
	}
}

func TestJournalCertifierPassesDamagedLogicalDescriptor(t *testing.T) {
	e := newEnv(t)
	enableResourceHistory(t, e)
	for range 3 {
		if err := e.st.Update(func(tx *store.Tx) error {
			_, err := tx.AppendEvent(contract.Event{Type: "test.control", Data: json.RawMessage(`{}`)})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		e.advance(2 * time.Second)
		for range 2 {
			if err := e.st.Update(func(tx *store.Tx) error { return tx.MaintainJournal(16) }); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := e.st.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	var ids []string
	if err := e.st.View(func(tx *store.Tx) error { var err error; ids, err = tx.JournalRangeCandidateIDs("", 16); return err }); err != nil || len(ids) != 3 {
		t.Fatal(ids, err)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return tx.PutRaw("journal_groups", ids[0], []byte(`{broken`)) }); err != nil {
		t.Fatal(err)
	}
	lease, err := work.Acquire(e.st, "group-key-filters", "damaged-logical-worker", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	after, err := e.ret.JournalKeyRangeStep(ctx, lease, "")
	if !errors.Is(err, store.ErrIntegrity) || after != ids[2] {
		t.Fatal("bad descriptor starved independent groups", after, err)
	}
	if stats := e.st.GroupKeyRoutingStatistics(); stats.JournalPublished != 2 {
		t.Fatal(stats)
	}
}
