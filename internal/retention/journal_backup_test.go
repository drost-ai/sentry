package retention_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

func TestBackupRestoresPartlyAccountedJournal(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 18; i++ {
		e.commitInline("/backup-journal", []byte("body"))
	}
	e.st.Close()
	e.protected = []string{"detector"}
	e.journal = store.JournalLimits{RetainBytes: 4096, HardCapBytes: 1 << 20}
	e.open()
	for i := 0; i < 2; i++ {
		if err := e.st.Update(func(tx *store.Tx) error { return tx.MaintainJournal(2) }); err != nil {
			t.Fatal(err)
		}
	}
	before, err := e.st.JournalState()
	if err != nil || before.AccountingComplete || before.ValueBytes == 0 {
		t.Fatalf("fixture not partly counted: %+v %v", before, err)
	}
	backup := filepath.Join(t.TempDir(), "backup")
	if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st, Validate: retention.CheckMetadata}, backup); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "restore")
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	bc, err := boltcat.Open(filepath.Join(dst, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, restored, _, err := migrate.RestoreCopy(ctx, backup, migrate.Destination{Backend: bc, StateDir: dst, Discard: func(_ context.Context) error { return nil }, Open: func() (*store.Store, error) {
		return store.Open(store.Options{Dir: dst, KeyFile: e.keyFile, Installation: inst, Catalog: bc, Clock: e.now, JournalLimits: e.journal, ProtectedConsumers: e.protected})
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	state, err := restored.JournalState()
	if err != nil || state.AccountingComplete || state.ValueBytes != before.ValueBytes || state.Head != before.Head {
		t.Fatalf("accounting changed during restore: before=%+v after=%+v err=%v", before, state, err)
	}
	for i := 0; i < 30; i++ {
		if err := restored.Update(func(tx *store.Tx) error { return tx.MaintainJournal(2) }); err != nil {
			t.Fatal(err)
		}
	}
	state, err = restored.JournalState()
	if err != nil || !state.AccountingComplete || state.Floor != 0 || state.ValueBytes <= before.ValueBytes {
		t.Fatalf("resumed accounting %+v %v", state, err)
	}
	if err := restored.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
}
