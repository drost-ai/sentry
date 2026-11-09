package retention

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

func TestMetadataOnlyGroupOwnersBlockIndividualDerivedExpiry(t *testing.T) {
	root := t.TempDir()
	key := filepath.Join(root, "key")
	if _, err := seal.GenerateKeyFile(key, "group-metadata-blocker"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Options{Dir: filepath.Join(root, "state"), KeyFile: key, Installation: "metadata-blocker"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.ConfigureEvidenceGroups(store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 16, MaxProtectedBytes: 16 << 20}); err != nil {
		t.Fatal(err)
	}
	svc := New(st, nil, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	id := contract.EvidenceIdentity{Installation: "metadata-blocker", Target: "target", Producer: "source", Epoch: "epoch00000001", Sequence: 1}.EvidenceID()
	x := store.GroupException{EvidenceID: id, Group: "eg_0000000000000001", Owners: map[string]bool{"incident\x00one": false, "incident\x00two": false}, ReservedBytes: 65536}
	if err := st.Update(func(tx *store.Tx) error {
		if err := tx.PutRaw("evidence_group_protected_ids", id, []byte(x.Group)); err != nil {
			return err
		}
		return tx.Put("evidence_group_exceptions", x.Group+"\x00"+id, x)
	}); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		if err := st.View(func(tx *store.Tx) error {
			why, err := svc.blockerFor(tx, id, KindDerived)
			if err == nil && why != want {
				t.Fatalf("derived expiry ignored current group owners: got%q want%q", why, want)
			}
			raw, err := svc.blockerFor(tx, id, KindRaw)
			if err == nil && raw == "held" {
				t.Fatal("metadata-only owner improperly retained raw")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	check("held")
	delete(x.Owners, "incident\x00one")
	if err := st.Update(func(tx *store.Tx) error { return tx.Put("evidence_group_exceptions", x.Group+"\x00"+id, x) }); err != nil {
		t.Fatal(err)
	}
	check("held")
	if err := st.Update(func(tx *store.Tx) error {
		if err := tx.Delete("evidence_group_protected_ids", id); err != nil {
			return err
		}
		return tx.Delete("evidence_group_exceptions", x.Group+"\x00"+id)
	}); err != nil {
		t.Fatal(err)
	}
	check("")
}
