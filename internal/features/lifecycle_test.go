package features

import (
	"context"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func handleStore(t *testing.T) *store.Store {
	t.Helper()
	root := t.TempDir()
	key := filepath.Join(root, "key")
	if _, err := seal.GenerateKeyFile(key, "handles"); err != nil {
		t.Fatal(err)
	}
	var backend catalog.Backend
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		db := pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "handles", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		var err error
		backend, err = pgcat.Open(context.Background(), pgcat.Options{DSN: db.RuntimeDSN, Schema: "handles", AllowInsecureLocal: true})
		if err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(store.Options{Dir: filepath.Join(root, "state"), KeyFile: key, Installation: "handle-test", Catalog: backend})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}
func handleWrite(t *testing.T, st *store.Store, fn func(*store.Tx) error) {
	t.Helper()
	if err := st.Update(fn); err != nil {
		t.Fatal(err)
	}
}
func TestSharedSensitiveHandleRetiresOnlyAfterEveryOwner(t *testing.T) {
	st := handleStore(t)
	var h string
	handleWrite(t, st, func(tx *store.Tx) error {
		if err := tx.Put(bucketHandleLifecycle, "state", handleLifecycle{Phase: "ready", Indexed: true, Actions: true}); err != nil {
			return err
		}
		var err error
		h, err = register(tx, "demo-web", KindHeaderValue, "authorization", "Bearer private-marker")
		if err != nil {
			return err
		}
		for _, owner := range []string{"feature/one", "feature/two", "action/active"} {
			if err := SetHandleOwner(tx, owner, "demo-web", []string{h, h}); err != nil {
				return err
			}
		}
		return nil
	})
	for _, owner := range []string{"feature/one", "feature/two"} {
		handleWrite(t, st, func(tx *store.Tx) error { return ReleaseHandleOwner(tx, owner) })
		if err := st.View(func(tx *store.Tx) error {
			v, found, err := Resolve(tx, "demo-web", h)
			if !found || v.Value != "Bearer private-marker" {
				t.Fatal("another owner's literal lost", v, found, err)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	abort := errors.New("abort owner release")
	if err := st.Update(func(tx *store.Tx) error {
		if err := ReleaseHandleOwner(tx, "action/active"); err != nil {
			return err
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	handleWrite(t, st, func(tx *store.Tx) error {
		_, found, err := Resolve(tx, "demo-web", h)
		if !found {
			t.Fatal("aborted release removed literal")
		}
		if err != nil {
			return err
		}
		return ReleaseHandleOwner(tx, "action/active")
	})
	if err := st.View(func(tx *store.Tx) error {
		_, found, err := Resolve(tx, "demo-web", h)
		if found {
			t.Fatal("unowned sensitive literal retained")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
func TestLegacyHandleBackfillCannotDeleteUnindexedOwner(t *testing.T) {
	st := handleStore(t)
	var h string
	one := (contract.EvidenceIdentity{Installation: "handle-test", Target: "demo-web", Producer: "gateway", Epoch: "handleepoch000001", Sequence: 1}).EvidenceID()
	two := (contract.EvidenceIdentity{Installation: "handle-test", Target: "demo-web", Producer: "gateway", Epoch: "handleepoch000001", Sequence: 2}).EvidenceID()
	ids := []string{one, two}
	if strings.Compare(ids[0], ids[1]) > 0 {
		ids[0], ids[1] = ids[1], ids[0]
	}
	handleWrite(t, st, func(tx *store.Tx) error {
		var err error
		h, err = register(tx, "demo-web", KindPath, "", "/private-path")
		if err != nil {
			return err
		}
		for _, id := range ids {
			f := contract.RequestFeatures{EvidenceID: id, Target: "demo-web", Path: contract.PathFeature{Handle: h}}
			if err := tx.Put(bucketFeatures, id, f); err != nil {
				return err
			}
		}
		return nil
	})
	if err := InitializeHandleActions(st, func(*store.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	handleWrite(t, st, func(tx *store.Tx) error { _, err := MaintainHandles(tx, 1); return err })
	handleWrite(t, st, func(tx *store.Tx) error { return Delete(tx, ids[0]) })
	if err := st.View(func(tx *store.Tx) error {
		_, found, err := Resolve(tx, "demo-web", h)
		if !found {
			t.Fatal("migration dropped unindexed owner's value")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for range 8 {
		handleWrite(t, st, func(tx *store.Tx) error { _, err := MaintainHandles(tx, 1); return err })
	}
	handleWrite(t, st, func(tx *store.Tx) error {
		_, found, err := Resolve(tx, "demo-web", h)
		if !found {
			t.Fatal("remaining owner lost literal")
		}
		if err != nil {
			return err
		}
		return Delete(tx, ids[1])
	})
	if err := st.View(func(tx *store.Tx) error {
		_, found, err := Resolve(tx, "demo-web", h)
		if found {
			t.Fatal("finished migration retained orphan")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
