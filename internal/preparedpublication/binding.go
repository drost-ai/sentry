package preparedpublication

import (
	"encoding/hex"
	"encoding/json"

	"github.com/drost-ai/sentry/internal/catalog"
)

// checkedBinding verifies the full current record-to-publication relation. The
// cache is one transaction attempt only; it never caches retirement authority.
func (r *Repository) checkedBinding(tx catalog.Tx, id string, raw []byte, cache map[string]intent) (binding, error) {
	var b binding
	if json.Unmarshal(raw, &b) != nil || b.Fact.Identity.Validate() != nil || b.Fact.Identity.Installation != r.installation || b.Fact.Identity.EvidenceID() != id || b.Receipt.EvidenceID != id || b.Receipt.JournalSeq == 0 || len(b.Fact.Fingerprint) != 64 {
		return b, ErrInvalid
	}
	if _, err := hex.DecodeString(b.Fact.Fingerprint); err != nil {
		return b, ErrInvalid
	}
	in, ok := cache[b.IntentID]
	if !ok {
		var err error
		in, err = r.lockedIntent(tx, b.IntentID)
		if err != nil {
			return b, err
		}
		cache[b.IntentID] = in
	}
	if in.State != "published" && in.State != "gc_pending" && in.State != "collected" {
		return b, ErrInvalid
	}
	if !b.Retired && in.State != "published" {
		return b, ErrInvalid
	}
	if b.Index < 0 || b.Index >= len(in.Facts) || len(in.Receipts) != len(in.Facts) || in.Facts[b.Index] != b.Fact || in.Receipts[b.Index] != b.Receipt {
		return b, ErrInvalid
	}
	return b, nil
}
