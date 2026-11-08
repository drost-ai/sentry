package pgcat

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
)

func TestReaderSnapshotPinsOwnerThroughLeaseLossAndHandoff(t *testing.T) {
	_, db := setup(t)
	old := open(t, db)
	defer old.Close()
	if err := old.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("handoff_reader"); err != nil {
			return err
		}
		return g.PutGroup("handoff_reader", "records", []byte("key"), []byte("actual bytes"))
	}); err != nil {
		t.Fatal(err)
	}
	entered, proceed := make(chan struct{}), make(chan struct{})
	var released bool
	defer func() {
		if !released {
			close(proceed)
		}
	}()
	readDone := make(chan error, 1)
	go func() {
		readDone <- old.View(ctx, func(raw catalog.Tx) error {
			g := raw.(catalog.GroupTx)
			if _, found, err := g.GroupState("handoff_reader"); err != nil || !found {
				return fmt.Errorf("missing fixture: %v", err)
			}
			close(entered)
			<-proceed
			value, err := g.GetGroup("handoff_reader", "records", []byte("key"))
			if err == nil && string(value) != "actual bytes" {
				return errors.New("old snapshot silently lost native contents")
			}
			return err
		})
	}()
	<-entered
	if err := old.lockConn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	type opened struct {
		backend *Backend
		err     error
	}
	newOwner := make(chan opened, 1)
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	go func() {
		b, err := Open(bounded, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true})
		newOwner <- opened{b, err}
	}()
	observer, err := pgx.Connect(ctx, db.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close(context.Background())
	deadline := time.Now().Add(3 * time.Second)
	for {
		select {
		case result := <-newOwner:
			if result.backend != nil {
				result.backend.Close()
			}
			t.Fatalf("owner handoff crossed a live old snapshot: %v", result.err)
		default:
		}
		var waiting bool
		if err := observer.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE relation='sentry_cat.catalog_owner'::regclass AND mode='AccessExclusiveLock' AND NOT granted)").Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("replacement did not reach owner-read barrier")
		}
		time.Sleep(time.Millisecond)
	}
	close(proceed)
	released = true
	if err := <-readDone; err != nil {
		t.Fatal(err)
	}
	result := <-newOwner
	if result.err != nil {
		t.Fatal(result.err)
	}
	newer := result.backend
	defer newer.Close()
	if err := newer.Update(ctx, func(raw catalog.Tx) error { return raw.(catalog.GroupTx).RetireGroup("handoff_reader") }); err != nil {
		t.Fatal(err)
	}
	if err := newer.Update(ctx, func(raw catalog.Tx) error { return raw.(catalog.GroupTx).PhysicalDropGroup("handoff_reader") }); err != nil {
		t.Fatal(err)
	}
	called := false
	if err := old.View(ctx, func(catalog.Tx) error { called = true; return nil }); !errors.Is(err, catalog.ErrFenced) || called {
		t.Fatal("old owner admitted a new snapshot", err, called)
	}
}

func TestExportedGroupedShareReadCannotBypassAdmission(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("share_guard"); err != nil {
			return err
		}
		return g.PutGroup("share_guard", "records", []byte("key"), []byte("actual bytes"))
	}); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("share admission refused")
	calls := 0
	guard := catalog.WithGroupReadGuard(ctx, func(catalog.GroupState) error { calls++; return refused })
	err := b.Update(guard, func(raw catalog.Tx) error {
		value, err := raw.GetForShare(catalog.GroupBucket("share_guard", "records"), []byte("key"))
		if value != nil || !errors.Is(err, refused) {
			t.Error("exported share read bypassed guard", string(value), err)
		}
		return nil // sticky refusal must abort even when caller ignores it
	})
	if !errors.Is(err, refused) || calls == 0 {
		t.Fatal("share admission was not enforced", calls, err)
	}
}
