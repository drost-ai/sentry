package spool

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/seal"
	"go.etcd.io/bbolt"
)

const spoolStateFormat = "drost.sentry.sensor-spool.v2"
const MaxCursorBytes = 2 << 20

// The array envelope makes earlier binaries refuse the state rather than
// interpreting encrypted checkpoint bytes as a missing/plain checkpoint.
func decodeSpoolMeta(raw []byte, out *meta) (legacy bool, err error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return false, errors.New("empty sensor spool metadata")
	}
	if raw[0] == '{' {
		return true, json.Unmarshal(raw, out)
	}
	if raw[0] != '[' {
		return false, errors.New("unrecognized sensor spool metadata")
	}
	var parts []json.RawMessage
	if err := json.Unmarshal(raw, &parts); err != nil {
		return false, err
	}
	var format string
	if len(parts) != 2 || json.Unmarshal(parts[0], &format) != nil || format != spoolStateFormat {
		return false, errors.New("unsupported sensor spool format")
	}
	return false, json.Unmarshal(parts[1], out)
}
func (s *Spool) cursorContext(name string) string {
	return fmt.Sprintf("sensor-spool/cursor/%d:%s/%s", len(s.opts.Installation), s.opts.Installation, name)
}
func (s *Spool) migrateCursors(tx *bbolt.Tx, legacy bool) error {
	b := tx.Bucket([]byte(bucketCursors))
	var replacements map[string][]byte
	if legacy {
		replacements = map[string][]byte{}
	}
	err := b.ForEach(func(k, v []byte) error {
		if legacy {
			if len(v) > MaxCursorBytes {
				return errors.New("legacy sensor checkpoint exceeds its size bound")
			}
			sealed, err := seal.SealBytes(s.key, s.cursorContext(string(k)), v)
			if err != nil {
				return err
			}
			replacements[string(k)] = sealed
			return nil
		}
		if _, err := seal.OpenBytes(s.key, s.cursorContext(string(k)), v, MaxCursorBytes); err != nil {
			return errors.New("sensor checkpoint cannot be authenticated; restore the correct spool key/state before reading its source")
		}
		return nil
	})
	if err != nil {
		return err
	}
	for k, v := range replacements {
		if err := b.Put([]byte(k), v); err != nil {
			return err
		}
	}
	return nil
}

// ReadCursor distinguishes a missing checkpoint from failed authentication.
// Runtime readers must stop/retry their source on an error, never reset to nil.
func (s *Spool) ReadCursor(name string) ([]byte, error) {
	var out []byte
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket([]byte(bucketCursors)).Get([]byte(name))
		if raw == nil {
			return nil
		}
		var err error
		out, err = seal.OpenBytes(s.key, s.cursorContext(name), raw, MaxCursorBytes)
		if err != nil {
			return errors.New("sensor checkpoint authentication failed")
		}
		return nil
	})
	return out, err
}
