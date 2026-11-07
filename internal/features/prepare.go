package features

import (
	"crypto/sha256"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// preparedBody is immutable and private to one ingest call. Its bounded
// fragments hold at most 16*64 bytes; the inspected prefix is not retained.
// It contains no configuration, authority decision or database handle.
type preparedBody struct {
	digest    [sha256.Size]byte
	size      int
	shape     contract.ValueShape
	fragments []bodyFragment
}

func analyzeBody(prefix []byte) *preparedBody {
	digest := sha256.Sum256(prefix)
	value := string(prefix)
	class := classOf(value)
	percent := percentRE.MatchString(value)
	fragments, shape := scanFragments(prefix)
	shape.Length, shape.Class, shape.PercentEncoded = len(prefix), class, percent
	return &preparedBody{digest: digest, size: len(prefix), shape: shape, fragments: fragments}
}
func (p *preparedBody) matches(prefix []byte) bool {
	return p != nil && p.size == len(prefix) && p.digest == sha256.Sum256(prefix)
}

// Prepare moves only pure, bounded body analysis before writer admission.
// Missing/unavailable staged bytes fall back to the ordinary committing path,
// which decides duplicate receipts and errors. A speculative read never
// registers handles or publishes features. Every commit attempt rereads the
// authenticated prefix and falls back if it changed. Segmented records keep
// their existing transaction-only path.
type preparedExtender = func(*store.Tx, *contract.ProducerRecord, string, contract.TargetConfig, *contract.Observation) error

func Prepare(st *store.Store, rec *contract.ProducerRecord) preparedExtender {
	return PrepareBatch(st, []*contract.ProducerRecord{rec})[0]
}

// PrepareBatch shares the catalog read across the bounded ingest batch. Pure
// analysis runs after that snapshot closes, without holding a database slot.
func PrepareBatch(st *store.Store, recs []*contract.ProducerRecord) []preparedExtender {
	return PrepareBatchInline(st, recs, nil)
}

// PrepareBatchInline analyzes supplied prefixes without publishing or trusting
// them as stored evidence. Every attempt still compares the authenticated
// transactional prefix and falls back if it differs. Missing inline parts use
// the established bounded snapshot read. Returned closures retain no plaintext.
func PrepareBatchInline(st *store.Store, recs []*contract.ProducerRecord, inputs []store.InlineBlob) []preparedExtender {
	out := make([]preparedExtender, len(recs))
	type key struct {
		epoch string
		seq   uint64
		part  string
	}
	provided := map[key]store.InlineBlob{}
	for _, in := range inputs {
		k := key{in.Epoch, in.Seq, in.Part}
		if _, found := provided[k]; !found {
			provided[k] = in
		}
	}
	var bodies []*contract.ProducerRecord
	var indexes []int
	for i, rec := range recs {
		out[i] = Extender
		if rec.HTTP != nil && rec.HTTP.Request.Body.Retained > 0 && hasRequestBlob(rec) {
			in, found := provided[key{rec.Identity.Epoch, rec.Identity.Sequence, contract.PartRequestBody}]
			if found {
				matched := false
				for _, ref := range rec.Blobs {
					if ref.Part == contract.PartRequestBody && ref.SHA256 == in.SHA256 && ref.Size == int64(len(in.Data)) {
						prefix := in.Data
						if len(prefix) > BodyInspectBytes {
							prefix = prefix[:BodyInspectBytes]
						}
						prepared := analyzeBody(prefix)
						out[i] = func(tx *store.Tx, actual *contract.ProducerRecord, id string, cfg contract.TargetConfig, obs *contract.Observation) error {
							return extendPrepared(tx, actual, id, cfg, obs, prepared)
						}
						matched = true
						break
					}
				}
				// A matched prefix has its own immutable analysis. If no
				// reference matched, use the ordinary snapshot path instead.
				if matched {
					continue
				}
			}
			bodies = append(bodies, rec)
			indexes = append(indexes, i)
		}
	}
	if len(bodies) == 0 {
		return out
	}
	prefixes, err := st.RecordBodyPrefixes(bodies, contract.PartRequestBody, BodyInspectBytes)
	if err != nil {
		return out
	}
	for i, prefix := range prefixes {
		prepared := analyzeBody(prefix)
		out[indexes[i]] = func(tx *store.Tx, actual *contract.ProducerRecord, id string, cfg contract.TargetConfig, obs *contract.Observation) error {
			return extendPrepared(tx, actual, id, cfg, obs, prepared)
		}
	}
	return out
}

// Segmented bodies keep the ordinary transactional projection path. Preparing
// them would need another bounded snapshot of their segment manifest.
func hasRequestBlob(rec *contract.ProducerRecord) bool {
	for _, b := range rec.Blobs {
		if b.Part == contract.PartRequestBody {
			return true
		}
	}
	return false
}
