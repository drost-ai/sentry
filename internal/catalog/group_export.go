package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

const GroupRegistryBucket = "\x00catalog_group"
const groupExportPrefix = "\x00catalog_group/"

func GroupBucket(id, bucket string) string { return groupExportPrefix + id + "/" + bucket }
func ParseGroupBucket(bucket string) (id, name string, ok bool) {
	if !strings.HasPrefix(bucket, groupExportPrefix) {
		return "", "", false
	}
	id, name, ok = strings.Cut(strings.TrimPrefix(bucket, groupExportPrefix), "/")
	return id, name, ok && ValidGroup(id) && name != ""
}

type groupRecord struct {
	ID      string `json:"id"`
	Retired bool   `json:"retired"`
}

func groupRecordBytes(g GroupState) []byte {
	v, _ := json.Marshal(groupRecord{g.ID, g.Retired})
	return v
}
func ExportGroupGet(g GroupTx, bucket string, key []byte) ([]byte, bool, error) {
	if bucket == GroupRegistryBucket {
		s, found, err := g.GroupState(string(key))
		if err != nil || !found {
			return nil, true, err
		}
		return groupRecordBytes(s), true, nil
	}
	if id, b, ok := ParseGroupBucket(bucket); ok {
		v, err := g.GetGroup(id, b, key)
		return v, true, err
	}
	return nil, false, nil
}
func ExportGroupPut(g GroupTx, bucket string, key, value []byte) (bool, error) {
	if bucket == GroupRegistryBucket {
		var r groupRecord
		if err := json.Unmarshal(value, &r); err != nil {
			return true, err
		}
		if r.ID != string(key) || !ValidGroup(r.ID) {
			return true, errors.New("invalid exported group identity")
		}
		if existing, found, err := g.GroupState(r.ID); err != nil {
			return true, err
		} else if found && existing.Retired && !r.Retired {
			return true, ErrGroupRetired
		} else if !found {
			if err := g.CreateGroup(r.ID); err != nil {
				if !errors.Is(err, ErrGroupCapacity) {
					return true, err
				}
				groups, e := g.Groups(true)
				if e != nil {
					return true, e
				}
				if e = g.PrepareGroupSlots(len(groups) + 1); e != nil {
					return true, e
				}
				if e = g.CreateGroup(r.ID); e != nil {
					return true, e
				}
			}
		}
		if r.Retired {
			return true, g.RetireGroup(r.ID)
		}
		return true, nil
	}
	if id, b, ok := ParseGroupBucket(bucket); ok {
		return true, g.PutGroup(id, b, key, value)
	}
	return false, nil
}
func ExportGroupDelete(g GroupTx, bucket string, key []byte) (bool, error) {
	if bucket == GroupRegistryBucket {
		return true, g.PhysicalDropGroup(string(key))
	}
	if id, b, ok := ParseGroupBucket(bucket); ok {
		return true, g.DeleteGroupKey(id, b, key)
	}
	return false, nil
}
func InScanRange(key []byte, o ScanOptions) bool {
	if !bytes.HasPrefix(key, o.Prefix) {
		return false
	}
	if o.Start == nil {
		return true
	}
	cmp := bytes.Compare(key, o.Start)
	if o.Reverse {
		return cmp < 0 || cmp == 0 && !o.Exclusive
	}
	return cmp > 0 || cmp == 0 && !o.Exclusive
}
func ExportGroupScan(g GroupTx, bucket string, o ScanOptions, fn func([]byte, []byte) error) (bool, error) {
	if bucket == GroupRegistryBucket {
		groups, err := g.Groups(true)
		if err != nil {
			return true, err
		}
		sort.Slice(groups, func(i, j int) bool {
			if o.Reverse {
				return groups[i].ID > groups[j].ID
			}
			return groups[i].ID < groups[j].ID
		})
		for _, s := range groups {
			if !InScanRange([]byte(s.ID), o) {
				continue
			}
			if err := fn([]byte(s.ID), groupRecordBytes(s)); err != nil {
				if errors.Is(err, ErrStop) {
					return true, nil
				}
				return true, err
			}
		}
		return true, nil
	}
	if id, b, ok := ParseGroupBucket(bucket); ok {
		return true, g.ScanGroup(id, b, o, fn)
	}
	return false, nil
}
func ExportGroupBuckets(g GroupTx) ([]string, error) {
	groups, err := g.Groups(true)
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		return nil, nil
	}
	out := []string{GroupRegistryBucket}
	for _, s := range groups {
		if s.Retired {
			continue
		}
		buckets, err := g.GroupBuckets(s.ID)
		if err != nil {
			return nil, err
		}
		for _, b := range buckets {
			out = append(out, GroupBucket(s.ID, b))
		}
	}
	return out, nil
}
