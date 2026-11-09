package store

import "strings"

const groupSharedFiles = "group_shared_files"

// One reference per (group, physical file), never one locator per record.
// Physical-resource discovery stays separate from constant-size logical expiry.
func (t *Tx) registerGroupSharedFile(group, file string) error {
	if group == "" {
		return nil
	}
	key := group + "\x00" + file
	if t.GetRaw(groupSharedFiles, key) != nil {
		return t.err
	}
	return t.PutRaw(groupSharedFiles, key, []byte("1"))
}

func (s *Store) AddGroupPayloadWork(fn func(*Tx, string) error) {
	s.groupPayloadWork = append(s.groupPayloadWork, fn)
}
func (t *Tx) wakeGroupPayloads(group string) error {
	found := false
	if err := t.ForEach(groupSharedFiles, group+"\x00", "", func(string, []byte) error { found = true; return ErrStop }); err != nil {
		return err
	}
	if !found {
		return nil
	}
	for _, fn := range t.s.groupPayloadWork {
		if err := fn(t, group); err != nil {
			return err
		}
	}
	return nil
}

// WakeGroupSharedFiles visits only a bounded page of physical resources. The
// durable group job remains until all edges have been handed to file collectors.
// Those collectors recheck actual owners and leases before touching ciphertext.
func (t *Tx) WakeGroupSharedFiles(group string, limit int) (bool, error) {
	if group == "" || strings.ContainsRune(group, 0) || limit < 1 || limit > 64 {
		return false, ErrIntegrity
	}
	var keys []string
	if err := t.ForEach(groupSharedFiles, group+"\x00", "", func(key string, value []byte) error {
		if string(value) != "1" {
			return ErrIntegrity
		}
		keys = append(keys, key)
		if len(keys) > limit {
			return ErrStop
		}
		return nil
	}); err != nil {
		return false, err
	}
	more := len(keys) > limit
	if more {
		keys = keys[:limit]
	}
	for _, key := range keys {
		file := strings.TrimPrefix(key, group+"\x00")
		if !contractSharedID(file) {
			return false, ErrIntegrity
		}
		var row sharedFileRow
		found, err := t.Get(bucketSharedFiles, file, &row)
		if err != nil {
			return false, err
		}
		if found {
			if row.File.ID != file {
				return false, ErrIntegrity
			}
			if !row.Deleting {
				if err := t.wakeSharedFile(file, false); err != nil {
					return false, err
				}
			} else {
				for _, fn := range t.s.sharedFileWork {
					if err := fn(t, file, false); err != nil {
						return false, err
					}
				}
			}
		}
		if err := t.Delete(groupSharedFiles, key); err != nil {
			return false, err
		}
	}
	return more, nil
}
