package store

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

type pendingScanObservedTx struct {
	catalog.Tx
	catalog.GroupTx
	catalog.GroupMembershipTx
	catalog.GroupSubsetScanner
	catalog.GroupWorkReporter
	selected [][]string
}

// Advertise the optional capability only when the real backend has it.
type pendingScanObservedNamespaceTx struct {
	*pendingScanObservedTx
	scoped         catalog.GroupNamespaceMembershipTx
	namespaceCalls int
}

func (t *pendingScanObservedNamespaceTx) MembershipGroupsForBucket(bucket string) ([]catalog.GroupState, error) {
	t.namespaceCalls++
	return t.scoped.MembershipGroupsForBucket(bucket)
}

func (t *pendingScanObservedTx) ScanGrouped(bucket string, o catalog.ScanOptions, fn func(string, []byte, []byte) error) error {
	return errors.New("certified pending scan used exhaustive native discovery")
}

func (t *pendingScanObservedTx) ScanGroupedSubset(bucket string, o catalog.ScanOptions, ids []string, fn func(string, []byte, []byte) error) error {
	t.selected = append(t.selected, append([]string(nil), ids...))
	return t.GroupSubsetScanner.ScanGroupedSubset(bucket, o, ids, fn)
}

func TestCertifiedPendingScanPreservesBoundsLegacyAndFallback(t *testing.T) {
	s, ids, groups := keyFilterFixture(t)
	keys := []string{"aa\x00" + ids[0], "bb\x00" + ids[1]}
	if err := s.Update(func(tx *Tx) error {
		tx.PrefetchRecordFacts(ids)
		for i, id := range ids {
			if err := tx.PutRelatedRaw("custody_pending", keys[i], bucketRecords, id, []byte("native")); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Commit the native row first: writing its legacy override in the same
	// overlay would replace that pending native write rather than create both.
	if err := s.Update(func(tx *Tx) error {
		return tx.PutLegacyRaw("custody_pending", keys[1], []byte("legacy override"))
	}); err != nil {
		t.Fatal(err)
	}
	certifyKeyGroups(t, s, groups)
	runtime := s.keyFilters.Load()
	read := func(o catalog.ScanOptions, observe bool) ([]string, [][]string, error) {
		var rows []string
		var selected [][]string
		err := s.View(func(tx *Tx) error {
			var wrapped *pendingScanObservedTx
			var scoped *pendingScanObservedNamespaceTx
			if observe {
				raw := tx.btx
				wrapped = &pendingScanObservedTx{Tx: raw, GroupTx: raw.(catalog.GroupTx), GroupMembershipTx: raw.(catalog.GroupMembershipTx), GroupWorkReporter: raw.(catalog.GroupWorkReporter), GroupSubsetScanner: raw.(catalog.GroupSubsetScanner)}
				if capability, ok := raw.(catalog.GroupNamespaceMembershipTx); ok {
					scoped = &pendingScanObservedNamespaceTx{pendingScanObservedTx: wrapped, scoped: capability}
					tx.btx = scoped
				} else {
					tx.btx = wrapped
				}
			}
			err := tx.scanCommitted("custody_pending", o, func(k, v []byte) error { rows = append(rows, string(k)+"="+string(v)); return nil })
			if wrapped != nil {
				selected = wrapped.selected
			}
			if scoped != nil && scoped.namespaceCalls == 0 {
				return errors.New("observed scan did not exercise actual namespace membership capability")
			}
			return err
		})
		return rows, selected, err
	}
	for _, o := range []catalog.ScanOptions{
		{}, {Prefix: []byte("bb")}, {Prefix: []byte("bb"), Reverse: true},
		{Start: []byte(keys[0]), Exclusive: true}, {Start: []byte(keys[1]), Exclusive: true, Reverse: true},
		{Prefix: []byte{0xff}}, {Start: []byte(keys[1]), Reverse: true},
	} {
		s.keyFilters.Store(nil)
		want, _, err := read(o, false)
		s.keyFilters.Store(runtime)
		if err != nil {
			t.Fatal(err)
		}
		got, selected, err := read(o, true)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("routed scan changed exact contents", o, got, want, err)
		}
		if string(o.Prefix) == "bb" {
			if len(selected) != 1 || !reflect.DeepEqual(selected[0], []string{groups[1] + "_d"}) {
				t.Fatal("unrelated certified partition was probed", selected)
			}
		}
	}
	// Native insertion outside the old bounds must invalidate exclusion. It
	// also invalidates identity-key exclusion, so there is only one fence.
	late := "zz\x00" + ids[0]
	if err := s.Update(func(tx *Tx) error {
		return tx.PutRelatedRaw("custody_pending", late, bucketRecords, ids[0], []byte("late"))
	}); err != nil {
		t.Fatal(err)
	}
	got, _, err := read(catalog.ScanOptions{Prefix: []byte("zz")}, true)
	if err != nil || !reflect.DeepEqual(got, []string{late + "=late"}) {
		t.Fatal("late pending key hidden by old bounds", got, err)
	}
}

func TestCertifiedPendingRangeRejectsLatePreparationAndKeepsDeletionSuperset(t *testing.T) {
	s, ids, groups := keyFilterFixture(t)
	key := "aa\x00" + ids[0]
	put := func(k string) error {
		return s.Update(func(tx *Tx) error {
			return tx.PutRelatedRaw("custody_pending", k, bucketRecords, ids[0], []byte("value"))
		})
	}
	if err := put(key); err != nil {
		t.Fatal(err)
	}
	p, err := s.PrepareGroupKeyFilter(context.Background(), groups[0])
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	if err := put("zz\x00" + ids[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.PublishGroupKeyFilter(p, func(*Tx) error { return nil }); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("stale pending bounds published", err)
	}
	certifyKeyGroups(t, s, groups)
	var before catalog.GroupState
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		before, _, err = g.GroupState(groups[0] + "_d")
		if err != nil {
			return err
		}
		return tx.DeleteRelated("custody_pending", key, bucketRecords, ids[0])
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		after, _, err := g.GroupState(groups[0] + "_d")
		if err == nil && (after.KeyRevision != before.KeyRevision || !reflect.DeepEqual(after.KeyFilterHead, before.KeyFilterHead)) {
			t.Fatal("deletion unnecessarily invalidated a safe superset")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
