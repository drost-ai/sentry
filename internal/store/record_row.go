package store

import "encoding/json"

// readRecordEntry is the single point-read boundary for record metadata.
// Existence-only reads may remain raw. It uses the transaction overlay and
// sticky error semantics, so savepoint rollback and aborted retries cannot
// serve a separately cached view of a record.
func (t *Tx) readRecordEntry(key string, out *recordEntry) (bool, error) {
	raw := t.GetRaw(bucketRecords, key)
	if raw == nil {
		return false, t.err
	}
	return true, t.decodeRecordEntry(key, raw, out)
}

// decodeRecordEntry is also used by snapshot, layout and validation scans.
// Existing JSON layouts and caller-specific semantic validation are unchanged.
// Future reference layouts must be recognized explicitly here; a decoding
// failure must never be treated as a request to try a legacy representation.
func (t *Tx) decodeRecordEntry(key string, raw []byte, out *recordEntry) error {
	return json.Unmarshal(raw, out)
}
