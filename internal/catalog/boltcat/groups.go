package boltcat

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"github.com/drost-ai/sentry/internal/catalog"
	"go.etcd.io/bbolt"
)

const groupStates = "\x00group_states"
const groupData = "\x00group_data"
const groupAllocation = "\x00group_allocation"

func (t *tx) PrepareGroupSlots(n int) error {
	if !t.Writable() {
		return catalog.ErrReadOnly
	}
	if n < 1 || n > 4096 {
		return errors.New("invalid group capacity")
	}
	root, err := t.bucket(groupData, true)
	if err != nil {
		return err
	}
	if root.Sequence() < uint64(n) {
		if err := root.SetSequence(uint64(n)); err != nil {
			return err
		}
	}
	// One-time conversion of older group registries, before serving. Native
	// metadata is excluded from generic backups; imported groups recount it.
	meta, err := t.bucket(groupAllocation, true)
	if err != nil {
		return err
	}
	format := root.Get([]byte("\x00membership_format"))
	if format != nil {
		if !bytes.Equal(format, []byte{1}) {
			return errors.New("unsupported native membership format")
		}
		if meta.Get([]byte("occupied")) == nil || !bytes.Equal(meta.Get([]byte("birth_ready")), []byte{1}) {
			return errors.New("native membership accounting is missing")
		}
	}
	if meta.Get([]byte("occupied")) == nil {
		var count uint64
		states, _ := t.bucket(groupStates, false)
		if states != nil {
			if err := states.ForEach(func(k, v []byte) error {
				var state catalog.GroupState
				if err := json.Unmarshal(v, &state); err != nil {
					return err
				}
				if state.ID != string(k) || root.Bucket(k) == nil {
					return errors.New("group allocation identity mismatch")
				}
				count++
				return nil
			}); err != nil {
				return err
			}
		}
		if count > root.Sequence() {
			return errors.New("invalid group allocation count")
		}
		if err := t.setAllocatedGroupCount(count); err != nil {
			return err
		}
	}
	if meta.Get([]byte("birth_ready")) == nil {
		var maximum uint64
		states, _ := t.bucket(groupStates, false)
		if states != nil {
			if err := states.ForEach(func(k, v []byte) error {
				var g catalog.GroupState
				if err := json.Unmarshal(v, &g); err != nil {
					return err
				}
				maximum = max(maximum, g.Generation)
				return nil
			}); err != nil {
				return err
			}
		}
		if err := meta.SetSequence(maximum); err != nil {
			return err
		}
		if err := meta.Put([]byte("birth_ready"), []byte{1}); err != nil {
			return err
		}
	}
	if root.Get([]byte("\x00namespace_ready")) == nil {
		states, _ := t.bucket(groupStates, false)
		var updates []catalog.GroupState
		if states != nil {
			if err := states.ForEach(func(k, v []byte) error {
				var g catalog.GroupState
				if err := json.Unmarshal(v, &g); err != nil {
					return err
				}
				data := root.Bucket(k)
				if data == nil {
					return errors.New("group data missing while indexing namespaces")
				}
				g.Buckets = nil
				if err := data.ForEach(func(k, v []byte) error {
					if v == nil {
						g.Buckets = append(g.Buckets, string(k))
					}
					return nil
				}); err != nil {
					return err
				}
				g.NamespaceComplete = true
				updates = append(updates, g)
				return nil
			}); err != nil {
				return err
			}
			for _, g := range updates {
				raw, err := json.Marshal(g)
				if err != nil {
					return err
				}
				if err := states.Put([]byte(g.ID), raw); err != nil {
					return err
				}
				t.groupWork.Writes++
			}
		}
		if err := root.Put([]byte("\x00namespace_ready"), []byte{1}); err != nil {
			return err
		}
	}
	if format == nil {
		if err := root.Put([]byte("\x00membership_format"), []byte{1}); err != nil {
			return err
		}
	}
	_, err = t.AllocatedGroupCount()
	return err
}
func (t *tx) AllocatedGroupCount() (int, error) {
	t.groupWork.Reads++
	meta, _ := t.bucket(groupAllocation, false)
	root, _ := t.bucket(groupData, false)
	if meta == nil || root == nil {
		return 0, errors.New("group allocation accounting not initialized")
	}
	raw := meta.Get([]byte("occupied"))
	if len(raw) != 8 {
		return 0, errors.New("invalid group allocation count")
	}
	n := binary.BigEndian.Uint64(raw)
	if n > root.Sequence() || n > 4096 {
		return 0, errors.New("invalid group allocation count")
	}
	return int(n), nil
}
func (t *tx) setAllocatedGroupCount(n uint64) error {
	meta, err := t.bucket(groupAllocation, true)
	if err != nil {
		return err
	}
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], n)
	t.groupWork.Writes++
	return meta.Put([]byte("occupied"), raw[:])
}
func (t *tx) CreateGroup(id string) error {
	if !catalog.ValidGroup(id) {
		return errors.New("invalid group name")
	}
	if !t.Writable() {
		return catalog.ErrReadOnly
	}
	if state, found, err := t.GroupState(id); err != nil {
		return err
	} else if found {
		if state.Retired {
			return catalog.ErrGroupRetired
		}
		return nil
	}
	states, err := t.bucket(groupStates, true)
	if err != nil {
		return err
	}
	root, err := t.bucket(groupData, true)
	if err != nil {
		return err
	}
	if root.Sequence() == 0 {
		// Generic snapshot import provisions slots after a capacity refusal.
		// This is an unprovisioned catalog, not inconsistent accounting.
		return catalog.ErrGroupCapacity
	}
	occupied, err := t.AllocatedGroupCount()
	if err != nil {
		return err
	}
	if uint64(occupied) >= root.Sequence() {
		return catalog.ErrGroupCapacity
	}
	if _, err := root.CreateBucket([]byte(id)); err != nil {
		return err
	}
	meta, _ := t.bucket(groupAllocation, false)
	if meta == nil || meta.Sequence() == math.MaxUint64 {
		return errors.New("native group generation unavailable")
	}
	birth, err := meta.NextSequence()
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(catalog.GroupState{ID: id, Generation: birth, NamespaceComplete: true})
	t.groupWork.Writes++
	if err := states.Put([]byte(id), raw); err != nil {
		return err
	}
	return t.setAllocatedGroupCount(uint64(occupied + 1))
}
func (t *tx) GroupState(id string) (catalog.GroupState, bool, error) {
	var s catalog.GroupState
	t.groupWork.Reads++
	b, _ := t.bucket(groupStates, false)
	if b == nil {
		return s, false, nil
	}
	raw := b.Get([]byte(id))
	if raw == nil {
		return s, false, nil
	}
	err := json.Unmarshal(raw, &s)
	if err == nil && s.ID != id {
		err = errors.New("group identity mismatch")
	}
	return s, true, err
}
func (t *tx) Groups(retired bool) ([]catalog.GroupState, error) {
	t.groupWork.Reads++
	var out []catalog.GroupState
	b, _ := t.bucket(groupStates, false)
	if b == nil {
		return out, nil
	}
	err := b.ForEach(func(k, v []byte) error {
		var s catalog.GroupState
		if err := json.Unmarshal(v, &s); err != nil {
			return err
		}
		if s.ID != string(k) {
			return errors.New("group identity mismatch")
		}
		if retired || !s.Retired {
			out = append(out, s)
		}
		return nil
	})
	return out, err
}
func (t *tx) groupBucket(id, bucket string, write bool) (*bbolt.Bucket, error) {
	s, found, err := t.GroupState(id)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, catalog.ErrGroupMissing
	}
	if s.Retired {
		return nil, catalog.ErrGroupRetired
	}
	if err := t.checkGroupRead(s); err != nil {
		return nil, err
	}
	root, _ := t.bucket(groupData, false)
	if root == nil {
		return nil, errors.New("group data missing")
	}
	g := root.Bucket([]byte(id))
	if g == nil {
		return nil, errors.New("group data missing")
	}
	b := g.Bucket([]byte(bucket))
	if b == nil && write {
		if !t.Writable() {
			return nil, catalog.ErrReadOnly
		}
		created, err := g.CreateBucket([]byte(bucket))
		if err != nil {
			return nil, err
		}
		if s.NamespaceComplete {
			s.Buckets = append(s.Buckets, bucket)
			raw, err := json.Marshal(s)
			if err != nil {
				return nil, err
			}
			states, _ := t.bucket(groupStates, false)
			if err := states.Put([]byte(id), raw); err != nil {
				return nil, err
			}
			t.groupWork.Writes++
		}
		return created, nil
	}
	return b, nil
}
func (t *tx) GetGroup(id, bucket string, key []byte) ([]byte, error) {
	b, err := t.groupBucket(id, bucket, false)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return nil, nil
	}
	t.groupWork.Reads++
	return bytes.Clone(b.Get(key)), nil
}

func (t *tx) GetGroupMany(id, bucket string, keys [][]byte) (map[string][]byte, error) {
	out := map[string][]byte{}
	if len(keys) == 0 {
		return out, nil
	}
	b, err := t.groupBucket(id, bucket, false)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return out, nil
	}
	t.groupWork.Reads++
	for _, k := range keys {
		if v := b.Get(k); v != nil {
			out[string(k)] = bytes.Clone(v)
		}
	}
	return out, nil
}
func (t *tx) GetGrouped(bucket string, key []byte) (catalog.GroupValue, bool, error) {
	m, err := t.GetGroupedMany(bucket, [][]byte{key})
	v, found := m[string(key)]
	return v, found, err
}
func (t *tx) GetGroupedMany(bucket string, keys [][]byte) (map[string]catalog.GroupValue, error) {
	out := map[string]catalog.GroupValue{}
	groups, err := t.Groups(false)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		b, err := t.groupBucket(g.ID, bucket, false)
		if err != nil {
			return nil, err
		}
		if b == nil {
			continue
		}
		for _, k := range keys {
			v := b.Get(k)
			if v == nil {
				continue
			}
			if _, found := out[string(k)]; found {
				return nil, catalog.ErrDuplicateGroupedKey
			}
			out[string(k)] = catalog.GroupValue{Group: g.ID, Value: bytes.Clone(v)}
		}
	}
	return out, nil
}
func (t *tx) PutGroup(id, bucket string, key, value []byte) error {
	changed, values, err := t.putGroupData(id, bucket, key, value)
	if err != nil {
		return err
	}
	if changed || values {
		return t.invalidateRecordState(id, changed, values)
	}
	return nil
}
func (t *tx) putGroupData(id, bucket string, key, value []byte) (bool, bool, error) {
	if !t.Writable() {
		return false, false, catalog.ErrReadOnly
	}
	b, err := t.groupBucket(id, bucket, true)
	if err != nil {
		return false, false, err
	}
	changed := (bucket == "records" || bucket == "custody" || bucket == "custody_pending" || bucket == "journal") && b.Get(key) == nil
	t.groupWork.Writes++
	return changed, bucket == "records" && (b.Get(key) == nil || !bytes.Equal(b.Get(key), value)), b.Put(key, value)
}
func (t *tx) DeleteGroupKey(id, bucket string, key []byte) error {
	changed, values, err := t.deleteGroupData(id, bucket, key)
	if err != nil {
		return err
	}
	if changed || values {
		return t.invalidateRecordState(id, changed, values)
	}
	return nil
}
func (t *tx) deleteGroupData(id, bucket string, key []byte) (bool, bool, error) {
	if !t.Writable() {
		return false, false, catalog.ErrReadOnly
	}
	b, err := t.groupBucket(id, bucket, false)
	if err != nil || b == nil {
		return false, false, err
	}
	changed := (bucket == "records" || bucket == "custody" || bucket == "journal") && b.Get(key) != nil
	t.groupWork.Writes++
	return changed, bucket == "records" && b.Get(key) != nil, b.Delete(key)
}
func (t *tx) invalidateRecordMembership(id string) error {
	return t.invalidateRecordState(id, true, false)
}
func (t *tx) invalidateRecordState(id string, keys, values bool) error {
	g, found, err := t.GroupState(id)
	if err != nil {
		return err
	}
	if !found {
		return catalog.ErrGroupMissing
	}
	if keys && g.KeyRevision == math.MaxUint64 || values && g.ValueRevision == math.MaxUint64 {
		return errors.New("record membership revision exhausted")
	}
	if keys {
		g.KeyRevision++
		g.KeyFilterHead = nil
	}
	if values {
		g.ValueRevision++
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return err
	}
	b, _ := t.bucket(groupStates, false)
	t.groupWork.Writes++
	return b.Put([]byte(id), raw)
}
func (t *tx) WriteGroupBatch(id string, b catalog.Batch) error {
	if len(b.PutBuckets) != len(b.PutKeys) || len(b.PutKeys) != len(b.PutValues) || len(b.DeleteBuckets) != len(b.DeleteKeys) || len(b.CounterBuckets) > 0 {
		return errors.New("invalid group batch")
	}
	changed, values := false, false
	for i, k := range b.PutKeys {
		yes, valueChanged, err := t.putGroupData(id, b.PutBuckets[i], k, b.PutValues[i])
		if err != nil {
			return err
		}
		changed = changed || yes
		values = values || valueChanged
	}
	for i, k := range b.DeleteKeys {
		yes, valueChanged, err := t.deleteGroupData(id, b.DeleteBuckets[i], k)
		if err != nil {
			return err
		}
		changed = changed || yes
		values = values || valueChanged
	}
	if changed || values {
		return t.invalidateRecordState(id, changed, values)
	}
	return nil
}
func (t *tx) ScanGroup(id, bucket string, o catalog.ScanOptions, fn func(k, v []byte) error) error {
	b, err := t.groupBucket(id, bucket, false)
	if err != nil {
		return err
	}
	if b == nil {
		return nil
	}
	return scanGroupBucket(b, o, fn)
}
func scanGroupBucket(b *bbolt.Bucket, o catalog.ScanOptions, fn func(k, v []byte) error) error {
	c := b.Cursor()
	var k, v []byte
	if o.Reverse {
		if o.Start != nil && (catalog.PrefixEnd(o.Prefix) == nil || bytes.Compare(o.Start, catalog.PrefixEnd(o.Prefix)) < 0) {
			k, v = c.Seek(o.Start)
			if k == nil {
				k, v = c.Last()
			} else if bytes.Compare(k, o.Start) > 0 || o.Exclusive && bytes.Equal(k, o.Start) {
				k, v = c.Prev()
			}
		} else if end := catalog.PrefixEnd(o.Prefix); end != nil {
			k, v = c.Seek(end)
			if k == nil {
				k, v = c.Last()
			} else {
				k, v = c.Prev()
			}
		} else {
			k, v = c.Last()
		}
	} else {
		start := o.Start
		if start == nil || bytes.Compare(start, o.Prefix) < 0 {
			start = o.Prefix
		}
		k, v = c.Seek(start)
		if o.Exclusive && bytes.Equal(k, o.Start) {
			k, v = c.Next()
		}
	}
	for k != nil && bytes.HasPrefix(k, o.Prefix) {
		if err := fn(bytes.Clone(k), bytes.Clone(v)); err != nil {
			if errors.Is(err, catalog.ErrStop) {
				return nil
			}
			return err
		}
		if o.Reverse {
			k, v = c.Prev()
		} else {
			k, v = c.Next()
		}
	}
	return nil
}
func (t *tx) ScanGrouped(bucket string, o catalog.ScanOptions, fn func(string, []byte, []byte) error) error {
	return t.scanGroupedSubset(bucket, o, nil, fn)
}
func (t *tx) scanGroupedSubset(bucket string, o catalog.ScanOptions, wanted map[string]bool, fn func(string, []byte, []byte) error) error {
	groups, err := t.Groups(false)
	if err != nil {
		return err
	}
	type cursor struct {
		g    string
		c    *bbolt.Cursor
		k, v []byte
	}
	var cursors []*cursor
	for _, g := range groups {
		if wanted != nil && !wanted[g.ID] {
			continue
		}
		b, err := t.groupBucket(g.ID, bucket, false)
		if err != nil {
			return err
		}
		if b == nil {
			continue
		}
		c := &cursor{g: g.ID, c: b.Cursor()}
		if o.Reverse {
			if o.Start != nil && (catalog.PrefixEnd(o.Prefix) == nil || bytes.Compare(o.Start, catalog.PrefixEnd(o.Prefix)) < 0) {
				c.k, c.v = c.c.Seek(o.Start)
				if c.k == nil {
					c.k, c.v = c.c.Last()
				} else if bytes.Compare(c.k, o.Start) > 0 || o.Exclusive && bytes.Equal(c.k, o.Start) {
					c.k, c.v = c.c.Prev()
				}
			} else if end := catalog.PrefixEnd(o.Prefix); end != nil {
				c.k, c.v = c.c.Seek(end)
				if c.k == nil {
					c.k, c.v = c.c.Last()
				} else {
					c.k, c.v = c.c.Prev()
				}
			} else {
				c.k, c.v = c.c.Last()
			}
		} else {
			start := o.Start
			if start == nil || bytes.Compare(start, o.Prefix) < 0 {
				start = o.Prefix
			}
			c.k, c.v = c.c.Seek(start)
			if o.Exclusive && bytes.Equal(c.k, o.Start) {
				c.k, c.v = c.c.Next()
			}
		}
		if c.k != nil && bytes.HasPrefix(c.k, o.Prefix) {
			cursors = append(cursors, c)
		}
	}
	for len(cursors) > 0 {
		best := 0
		for i := 1; i < len(cursors); i++ {
			n := bytes.Compare(cursors[i].k, cursors[best].k)
			if n == 0 {
				return catalog.ErrDuplicateGroupedKey
			}
			if !o.Reverse && n < 0 || o.Reverse && n > 0 {
				best = i
			}
		}
		c := cursors[best]
		if err := fn(c.g, bytes.Clone(c.k), bytes.Clone(c.v)); err != nil {
			if errors.Is(err, catalog.ErrStop) {
				return nil
			}
			return err
		}
		if o.Reverse {
			c.k, c.v = c.c.Prev()
		} else {
			c.k, c.v = c.c.Next()
		}
		if c.k == nil || !bytes.HasPrefix(c.k, o.Prefix) {
			cursors = append(cursors[:best], cursors[best+1:]...)
		}
	}
	return nil
}

func (t *tx) RetireGroup(id string) error {
	if !t.Writable() {
		return catalog.ErrReadOnly
	}
	s, found, err := t.GroupState(id)
	if err != nil {
		return err
	}
	if !found {
		return catalog.ErrGroupMissing
	}
	if s.Retired {
		return nil
	}
	s.Retired = true
	raw, _ := json.Marshal(s)
	b, _ := t.bucket(groupStates, false)
	t.groupWork.Writes++
	return b.Put([]byte(id), raw)
}
func (t *tx) PhysicalDropGroup(id string) error {
	if !t.Writable() {
		return catalog.ErrReadOnly
	}
	s, found, err := t.GroupState(id)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	if !s.Retired {
		return fmt.Errorf("%w: active group", catalog.ErrGroupRetired)
	}
	root, _ := t.bucket(groupData, false)
	if root != nil {
		if err := root.DeleteBucket([]byte(id)); err != nil && !errors.Is(err, bbolt.ErrBucketNotFound) {
			return err
		}
	}
	occupied, err := t.AllocatedGroupCount()
	if err != nil {
		return err
	}
	if occupied < 1 {
		return errors.New("group allocation underflow")
	}
	b, _ := t.bucket(groupStates, false)
	t.groupWork.PhysicalDrops++
	if err := b.Delete([]byte(id)); err != nil {
		return err
	}
	return t.setAllocatedGroupCount(uint64(occupied - 1))
}
func (t *tx) GroupWork() catalog.GroupWork { return t.groupWork }

func (t *tx) GroupBuckets(id string) ([]string, error) {
	state, found, err := t.GroupState(id)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, catalog.ErrGroupMissing
	}
	if state.Retired {
		return nil, catalog.ErrGroupRetired
	}
	if err := t.checkGroupRead(state); err != nil {
		return nil, err
	}
	root, _ := t.bucket(groupData, false)
	g := root.Bucket([]byte(id))
	var out []string
	err = g.ForEachBucket(func(k []byte) error { out = append(out, string(k)); return nil })
	return out, err
}
func (t *tx) GetGroupedForShare(bucket string, key []byte) (catalog.GroupValue, bool, error) {
	if !t.Writable() {
		return catalog.GroupValue{}, false, catalog.ErrReadOnly
	}
	return t.GetGrouped(bucket, key)
}
