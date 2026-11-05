package retention_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

func TestJournalBudgetDoesNotShrinkWithOutcomeBatch(t *testing.T) {
	e := newEnv(t)
	e.journal = store.JournalLimits{RetainSeconds: 60}
	e.protected = []string{"detector"}
	e.reopen()
	for i := 0; i < 8; i++ {
		if err := e.st.Update(func(tx *store.Tx) error { return tx.MaintainJournal(1024) }); err != nil {
			t.Fatal(err)
		}
		s, err := e.st.JournalState()
		if err != nil {
			t.Fatal(err)
		}
		if s.AccountingComplete {
			break
		}
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		for i := 0; i < 2048; i++ {
			if _, err := tx.AppendEvent(contract.Event{Type: contract.EventCoverageChanged, Target: e.binding.Target, Subject: contract.Subject{Kind: "coverage", ID: fmt.Sprint(i)}}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	head := e.st.JournalHead()
	capFloor := head - 512
	if err := e.st.Update(func(tx *store.Tx) error { return tx.SetCheckpoint("detector", capFloor) }); err != nil {
		t.Fatal(err)
	}
	e.advance(2 * time.Minute)
	cfg := retention.MetadataConfig{Journal: e.journal}
	m := terminalService(t, e, cfg)
	retention.SetMetadataBatchForTest(m, 8)
	before, err := e.st.JournalState()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Step(); err != nil {
		t.Fatal(err)
	}
	after, err := e.st.JournalState()
	if err != nil {
		t.Fatal(err)
	}
	if after.Floor-before.Floor != 1024 {
		t.Fatalf("journal inherited tiny outcome batch: floor%d→%d", before.Floor, after.Floor)
	}
	if _, err := m.Step(); err != nil {
		t.Fatal(err)
	}
	pinned, err := e.st.JournalState()
	if err != nil {
		t.Fatal(err)
	}
	if pinned.Floor != capFloor || pinned.ValueBytes == 0 {
		t.Fatalf("protected journal crossed or failed to reach safe floor: %+v", pinned)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return tx.SetCheckpoint("detector", head) }); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Step(); err != nil {
		t.Fatal(err)
	}
	final, err := e.st.JournalState()
	if err != nil || final.Floor != head || final.ValueBytes != 0 {
		t.Fatalf("released journal did not drain: %+v %v", final, err)
	}
	if err := e.st.View(func(tx *store.Tx) error { return tx.ValidateJournalAccounting() }); err != nil {
		t.Fatal(err)
	}
}
