package boltcat

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/drost-ai/sentry/internal/catalog"
)

func (t *tx) MembershipGroups() ([]catalog.GroupState, error) { return t.Groups(false) }

func (t *tx) ScanGroupRecordKeys(id string, fn func([]byte) error) error {
	b, err := t.groupBucket(id, "records", false)
	if err != nil || b == nil {
		return err
	}
	t.groupWork.Reads++
	err = b.ForEach(func(key, _ []byte) error { return fn(bytes.Clone(key)) })
	if errors.Is(err, catalog.ErrStop) {
		return nil
	}
	return err
}

func (t *tx) InstallGroupKeyFilter(expected catalog.GroupState, head, bitmap []byte) error {
	if !t.Writable() {
		return catalog.ErrReadOnly
	}
	if len(head) == 0 || len(head) > 4096 || len(bitmap) == 0 || len(bitmap) > 1<<20 {
		return errors.New("invalid bounded group filter")
	}
	current, found, err := t.GroupState(expected.ID)
	if err != nil {
		return err
	}
	if !found || current.Retired || current.Slot != expected.Slot || current.Generation != expected.Generation || current.KeyRevision != expected.KeyRevision {
		return catalog.ErrGroupChanged
	}
	if err := t.PutGroup(expected.ID, catalog.RecordKeyFilterBucket, []byte("bitmap"), bitmap); err != nil {
		return err
	}
	current, _, err = t.GroupState(expected.ID)
	if err != nil {
		return err
	}
	current.KeyFilterHead = bytes.Clone(head)
	raw, err := json.Marshal(current)
	if err != nil {
		return err
	}
	b, _ := t.bucket(groupStates, false)
	t.groupWork.Writes++
	return b.Put([]byte(current.ID), raw)
}

func (t *tx) GetGroupedSubset(bucket string, keys [][]byte, ids []string) (map[string]catalog.GroupValue, error) {
	out := map[string]catalog.GroupValue{}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		rows, err := t.GetGroupMany(id, bucket, keys)
		if errors.Is(err, catalog.ErrGroupMissing) || errors.Is(err, catalog.ErrGroupRetired) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for key, value := range rows {
			if _, duplicate := out[key]; duplicate {
				return nil, catalog.ErrDuplicateGroupedKey
			}
			out[key] = catalog.GroupValue{Group: id, Value: value}
		}
	}
	return out, nil
}

func (t *tx) ScanGroupIdentityKeys(id string, fn func([]byte) error) error {
	for _, bucket := range []string{"records", "custody"} {
		b, err := t.groupBucket(id, bucket, false)
		if err != nil {
			return err
		}
		if b == nil {
			continue
		}
		t.groupWork.Reads++
		if err := b.ForEach(func(key, _ []byte) error { return fn(bytes.Clone(key)) }); err != nil {
			if errors.Is(err, catalog.ErrStop) {
				return nil
			}
			return err
		}
	}
	return nil
}

func (t *tx) ScanGroupPendingKeys(id string, fn func([]byte) error) error {
	b, err := t.groupBucket(id, "custody_pending", false)
	if err != nil || b == nil {
		return err
	}
	t.groupWork.Reads++
	err = b.ForEach(func(key, _ []byte) error { return fn(bytes.Clone(key)) })
	if errors.Is(err, catalog.ErrStop) {
		return nil
	}
	return err
}

func (t *tx) ScanGroupJournalKeys(id string, fn func([]byte) error) error {
	b, err := t.groupBucket(id, "journal", false)
	if err != nil || b == nil {
		return err
	}
	t.groupWork.Reads++
	err = b.ForEach(func(key, _ []byte) error { return fn(bytes.Clone(key)) })
	if errors.Is(err, catalog.ErrStop) {
		return nil
	}
	return err
}

func (t *tx) InstallGroupRangeHead(expected catalog.GroupState, head []byte) error {
	if !t.Writable() {
		return catalog.ErrReadOnly
	}
	if len(head) == 0 || len(head) > 4096 {
		return errors.New("invalid bounded native range head")
	}
	current, found, err := t.GroupState(expected.ID)
	if err != nil {
		return err
	}
	if !found || current.Retired || current.Slot != expected.Slot || current.Generation != expected.Generation || current.KeyRevision != expected.KeyRevision {
		return catalog.ErrGroupChanged
	}
	current.KeyFilterHead = bytes.Clone(head)
	raw, err := json.Marshal(current)
	if err != nil {
		return err
	}
	b, _ := t.bucket(groupStates, false)
	t.groupWork.Writes++
	return b.Put([]byte(current.ID), raw)
}

func (t *tx) ScanGroupedSubset(bucket string, opts catalog.ScanOptions, ids []string, fn func(string, []byte, []byte) error) error {
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	return t.scanGroupedSubset(bucket, opts, want, fn)
}
