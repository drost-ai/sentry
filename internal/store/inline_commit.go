package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// InlineCommitSupported identifies the catalog-body path. Shared payloads and
// larger bodies keep their separately durable file-staging protocol.
func (s *Store) InlineCommitSupported(blobs []InlineBlob) bool {
	if s.sharedPayloads || len(blobs) == 0 || len(blobs) > 4*contract.MaxBatchRecords {
		return false
	}
	for _, b := range blobs {
		if len(b.Data) > CatalogBodyMax {
			return false
		}
	}
	return true
}

type preparedInline struct {
	input           InlineBlob
	id, mac, blobID string
	sealed          []byte
	size            int64
	invalid         error
	owner           int
}
type preparedInlineBatch struct {
	binding ProducerBinding
	items   []preparedInline
}

// CommitRecordsWithInline is an experimental composition for small inline
// bodies. No blob receipt is returned separately: the final record receipt
// follows the transaction that stages its bytes and publishes it. Standalone
// StageBlobs/StageBlob remain unchanged. Input hashing/sealing precedes writer
// admission; every attempt still checks current epochs, identities and staged
// or committed bytes. Per-record rejection preserves valid staged parts,
// just as the existing batch route does; a whole failed call claims nothing.
// owners maps each body to its index in recs; -1 preserves a staged part for a
// record already rejected by the caller's schema checks. Indices, not evidence
// IDs, keep conflicting records for one identity from sharing an error outcome.
func (s *Store) CommitRecordsWithInline(b ProducerBinding, recs []*contract.ProducerRecord, blobs []InlineBlob, owners []int, project Projector) ([]CommitResult, error) {
	finish, err := s.operation()
	if err != nil {
		return nil, err
	}
	defer finish()
	if !s.InlineCommitSupported(blobs) || len(recs) > contract.MaxBatchRecords || len(owners) != len(blobs) {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "inline composition requires bounded catalog-stored bodies")
	}
	prepared := &preparedInlineBatch{binding: b, items: make([]preparedInline, len(blobs))}
	for i, in := range blobs {
		p := &prepared.items[i]
		p.owner = owners[i]
		if p.owner < -1 || p.owner >= len(recs) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "inline blob names an invalid record index")
		}
		if p.owner >= 0 && (recs[p.owner].Identity.Epoch != in.Epoch || recs[p.owner].Identity.Sequence != in.Seq) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "inline blob's epoch and sequence differ from its record")
		}
		// Retain identity/size/digest only. The caller's mutable plaintext is
		// not used after this preparation returns.
		p.input = InlineBlob{Epoch: in.Epoch, Seq: in.Seq, Part: in.Part, SHA256: in.SHA256}
		if !contract.ValidPart(in.Part) || !shaRE.MatchString(in.SHA256) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "inline blob needs a known part and a 64-hex SHA-256")
		}
		identity, err := s.identity(b, in.Epoch, in.Seq)
		if err != nil {
			return nil, err
		}
		p.id, p.mac, p.blobID = identity.EvidenceID(), s.MAC([]byte("blob-sha"), []byte(in.SHA256)), contract.NewID("bl")
		digest := sha256.Sum256(in.Data)
		if hex.EncodeToString(digest[:]) != in.SHA256 {
			p.invalid = contract.Errorf(contract.ErrInvalidRequest, "inline blob bytes do not match its SHA-256").WithDetail("reason", "digest_mismatch")
		}
		p.sealed, err = seal.SealBytes(s.key, blobContext(p.id, in.Part), in.Data)
		if err != nil {
			return nil, err
		}
		// Size is authenticated by the sealed stream; keep the clear input
		// length explicitly instead of retaining its source buffer.
		p.size = int64(len(in.Data))
	}
	return s.commitRecords(b, recs, project, prepared)
}

func (p *preparedInlineBatch) stage(tx *Tx) (map[int]error, error) {
	var epochs, staged, records []string
	for _, b := range p.items {
		epochs = append(epochs, epochKey(p.binding, b.input.Epoch))
		staged = append(staged, stagedKey(b.id, b.input.Part))
		records = append(records, b.id)
	}
	tx.Prefetch(bucketEpochs, epochs)
	tx.Prefetch(bucketStaged, staged)
	tx.Prefetch(bucketRecords, records)
	// Snapshot the batch's starting staging state before any sibling writes.
	// Newly provided bytes still need their own digest check even when an
	// earlier item in this transaction stages the same identity and part.
	checks := make([]struct {
		done bool
		err  error
	}, len(p.items))
	for i, b := range p.items {
		_, checks[i].done, checks[i].err = tx.existingBlob(p.binding, b.input.Epoch, b.id, b.input.Part, b.input.SHA256, b.mac)
		if err := checks[i].err; err != nil {
			var apiErr *contract.APIError
			if !errors.As(err, &apiErr) || tx.err != nil {
				return nil, err
			}
		}
	}
	failed := map[int]error{}
	for i, b := range p.items {
		sp := tx.Savepoint()
		done, err := checks[i].done, checks[i].err
		if err == nil && !done {
			err = b.invalid
			if err == nil {
				var existing *contract.BlobReceipt
				existing, err = tx.stageRow(b.id, b.input.Part, b.input.SHA256, b.mac, b.blobID, b.size, true)
				if err == nil && existing == nil {
					err = tx.PutLegacyRaw(bucketBodies, b.blobID, b.sealed)
				}
			}
		}
		if err != nil {
			var apiErr *contract.APIError
			if !errors.As(err, &apiErr) || tx.err != nil {
				return nil, err
			}
			tx.RollbackTo(sp)
			if failed[b.owner] == nil {
				failed[b.owner] = err
			}
		}
	}
	return failed, nil
}
