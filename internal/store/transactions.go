package store

import (
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Transactions (E02 EC-07). Every v2 HTTP record carrying a request ID has
// a transaction entry. A live transaction's entry is created by its
// open-stage record, extended by each committed stream segment and closed by
// its final (or abandoned) record, whose manifest must equal what was
// committed. The platform keeps its own running digest of each part, so the
// gateway's manifest digest is checked, not trusted. Short transactions
// (one record, blobs) get a final entry directly.

const bucketTransactions = "transactions"

// Transaction states.
const (
	TxOpen      = "open"
	TxFinal     = "final"
	TxAbandoned = "abandoned"
)

type txSegment struct {
	EvidenceID string `json:"evidence_id"`
	Sequence   uint64 `json:"sequence"`
	Index      int    `json:"index"`
	Offset     int64  `json:"offset"`
	Length     int64  `json:"length"`
	SHA256     string `json:"sha256"`
}

type txPart struct {
	NextOffset int64                `json:"next_offset"`
	NextIndex  int                  `json:"next_index"`
	Segments   []txSegment          `json:"segments"`
	Gaps       []contract.ByteRange `json:"gaps,omitempty"`
	// HashState is the sealed SHA-256 state over the retained bytes.
	HashState []byte `json:"hash_state,omitempty"`
}

// TxEntry is the catalog row of one transaction.
type TxEntry struct {
	Target          string                  `json:"target"`
	RequestID       string                  `json:"request_id"`
	Producer        string                  `json:"producer"`
	Epoch           string                  `json:"epoch"`
	State           string                  `json:"state"`
	OpenEvidenceID  string                  `json:"open_evidence_id,omitempty"`
	OpenSequence    uint64                  `json:"open_sequence,omitempty"`
	FinalEvidenceID string                  `json:"final_evidence_id,omitempty"`
	ObservedAt      time.Time               `json:"observed_at"`
	OpenDurableAt   *time.Time              `json:"open_durable_at,omitempty"`
	FinalizedAt     *time.Time              `json:"finalized_at,omitempty"`
	Parts           map[string]*txPart      `json:"parts"`
	Source          *contract.SourceSummary `json:"source,omitempty"`
}

func txKey(target, requestID string) string { return target + "\x00" + requestID }

func hashContext(target, requestID, part string) string {
	return "transaction-hash/" + target + "/" + requestID + "/" + part
}

// Transaction returns the entry of a request on target.
func (t *Tx) Transaction(target, requestID string) (*TxEntry, error) {
	var e TxEntry
	found, err := t.Get(bucketTransactions, txKey(target, requestID), &e)
	if err != nil || !found {
		return nil, err
	}
	return &e, nil
}

// Transaction is Tx.Transaction outside a transaction.
func (s *Store) Transaction(target, requestID string) (e *TxEntry, err error) {
	err = s.View(func(tx *Tx) error {
		e, err = tx.Transaction(target, requestID)
		return err
	})
	return e, err
}

func conflict(reason, format string, args ...any) error {
	return contract.Errorf(contract.ErrConflict, format, args...).WithDetail("reason", reason)
}

// applyTransaction validates rec against its transaction and updates the
// entry, inside the record's commit. source is the record's projected
// source (for segments it comes from the entry).
func (t *Tx) applyTransaction(b ProducerBinding, rec *contract.ProducerRecord, evidenceID string, now time.Time, source *contract.SourceSummary) (*TxEntry, error) {
	switch {
	case rec.Kind == contract.KindStreamSegment:
		return t.applySegment(b, rec, evidenceID, now)
	case rec.HTTP == nil || rec.HTTP.RequestID == "":
		return nil, nil
	}
	h := rec.HTTP
	key := txKey(rec.Identity.Target, h.RequestID)
	e, err := t.Transaction(rec.Identity.Target, h.RequestID)
	if err != nil {
		return nil, err
	}
	switch rec.Stage() {
	case contract.StageOpen:
		if e != nil {
			return nil, conflict("transaction_exists", "a transaction with this request id already exists")
		}
		at := now
		e = &TxEntry{Target: rec.Identity.Target, RequestID: h.RequestID, Producer: b.Producer, Epoch: rec.Identity.Epoch, State: TxOpen,
			OpenEvidenceID: evidenceID, OpenSequence: rec.Identity.Sequence, ObservedAt: rec.ObservedAt, OpenDurableAt: &at, Parts: map[string]*txPart{}, Source: source}
	default:
		final := TxFinal
		if rec.Stage() == contract.StageAbandoned {
			final = TxAbandoned
		}
		if e == nil {
			if len(h.Segments) > 0 || rec.Stage() == contract.StageAbandoned {
				return nil, conflict("transaction_not_open", "a segmented or abandoned record needs its open-stage record first")
			}
			e = &TxEntry{Target: rec.Identity.Target, RequestID: h.RequestID, Producer: b.Producer, Epoch: rec.Identity.Epoch, ObservedAt: rec.ObservedAt, Parts: map[string]*txPart{}, Source: source}
		} else {
			if e.State != TxOpen {
				return nil, conflict("transaction_closed", "the transaction is already %s", e.State)
			}
			if e.Producer != b.Producer || e.Epoch != rec.Identity.Epoch {
				return nil, conflict("transaction_owner", "the transaction belongs to another producer epoch")
			}
			if err := t.checkManifest(e, h.Segments); err != nil {
				return nil, err
			}
		}
		at := now
		e.State, e.FinalEvidenceID, e.FinalizedAt = final, evidenceID, &at
	}
	return e, t.Put(bucketTransactions, key, e)
}

func (t *Tx) applySegment(b ProducerBinding, rec *contract.ProducerRecord, evidenceID string, now time.Time) (*TxEntry, error) {
	sg := rec.Segment
	if sg.Length > contract.MaxSegmentBytes {
		return nil, conflict("segment_too_large", "a stream segment is at most %d bytes", contract.MaxSegmentBytes)
	}
	e, err := t.Transaction(rec.Identity.Target, sg.RequestID)
	if err != nil {
		return nil, err
	}
	if e == nil || e.OpenSequence != sg.OpenRecord || e.Producer != b.Producer || e.Epoch != rec.Identity.Epoch {
		return nil, conflict("segment_without_open_record", "the segment names no open transaction of this producer epoch")
	}
	if e.State != TxOpen {
		return nil, conflict("transaction_closed", "the transaction is already %s", e.State)
	}
	p := e.Parts[sg.Part]
	if p == nil {
		p = &txPart{}
		e.Parts[sg.Part] = p
	}
	switch {
	case sg.Index != p.NextIndex:
		return nil, conflict("segment_out_of_order", "segment %d of %s arrived; segment %d is next", sg.Index, sg.Part, p.NextIndex)
	case sg.Offset < p.NextOffset:
		return nil, contract.Errorf(contract.ErrIdentityConflict, "segment overlaps bytes already committed for this part").WithDetail("reason", "range_conflict")
	case sg.Offset > p.NextOffset:
		p.Gaps = append(p.Gaps, contract.ByteRange{Offset: p.NextOffset, Length: sg.Offset - p.NextOffset})
	}
	// The platform's own running digest over the bytes it holds.
	data, err := t.BlobPrefix(evidenceID, sg.Part, contract.MaxSegmentBytes)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != sg.Length {
		return nil, conflict("segment_length", "segment blob is %d bytes, the record says %d", len(data), sg.Length)
	}
	h := sha256.New()
	if p.HashState != nil {
		state, err := t.OpenValue(hashContext(e.Target, e.RequestID, sg.Part), p.HashState, 1024)
		if err != nil {
			return nil, err
		}
		if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
			return nil, err
		}
	}
	h.Write(data)
	state, _ := h.(encoding.BinaryMarshaler).MarshalBinary()
	if p.HashState, err = t.SealValue(hashContext(e.Target, e.RequestID, sg.Part), state); err != nil {
		return nil, err
	}
	p.Segments = append(p.Segments, txSegment{EvidenceID: evidenceID, Sequence: rec.Identity.Sequence, Index: sg.Index, Offset: sg.Offset, Length: sg.Length, SHA256: sg.SHA256})
	p.NextIndex, p.NextOffset = sg.Index+1, sg.Offset+sg.Length
	return e, t.Put(bucketTransactions, txKey(e.Target, e.RequestID), e)
}

// checkManifest requires a final manifest to equal the committed segments,
// gaps and running digest of every part.
func (t *Tx) checkManifest(e *TxEntry, manifests []contract.PartManifest) error {
	byPart := map[string]contract.PartManifest{}
	for _, m := range manifests {
		byPart[m.Part] = m
	}
	for part, p := range e.Parts {
		if len(p.Segments) == 0 {
			continue
		}
		m, ok := byPart[part]
		if !ok || len(m.Segments) != len(p.Segments) || len(m.Gaps) != len(p.Gaps) {
			return conflict("manifest_mismatch", "the final manifest for %s does not list the committed segments", part)
		}
		for i, s := range p.Segments {
			ms := m.Segments[i]
			if ms.Sequence != s.Sequence || ms.Index != s.Index || ms.Offset != s.Offset || ms.Length != s.Length || ms.SHA256 != s.SHA256 {
				return conflict("manifest_mismatch", "the final manifest for %s does not match segment %d", part, i)
			}
		}
		for i, g := range p.Gaps {
			if m.Gaps[i] != g {
				return conflict("manifest_mismatch", "the final manifest for %s does not match its gaps", part)
			}
		}
		digest, err := t.partDigest(e, part)
		if err != nil {
			return err
		}
		if digest != m.SHA256 {
			return conflict("manifest_digest_mismatch", "the final manifest digest for %s differs from the committed bytes", part)
		}
		delete(byPart, part)
	}
	if len(byPart) > 0 {
		return conflict("manifest_mismatch", "the final manifest lists parts with no committed segments")
	}
	return nil
}

func (t *Tx) partDigest(e *TxEntry, part string) (string, error) {
	p := e.Parts[part]
	if p == nil || p.HashState == nil {
		return "", nil
	}
	state, err := t.OpenValue(hashContext(e.Target, e.RequestID, part), p.HashState, 1024)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// TransactionView is the projected manifest of a transaction.
func (e *TxEntry) View() contract.TransactionView {
	v := contract.TransactionView{Format: contract.FormatTransaction, RequestID: e.RequestID, Target: e.Target, State: e.State,
		OpenEvidenceID: e.OpenEvidenceID, FinalEvidenceID: e.FinalEvidenceID, ObservedAt: e.ObservedAt, OpenDurableAt: e.OpenDurableAt,
		FinalizedAt: e.FinalizedAt, Parts: []contract.TransactionPart{}, Archive: contract.ArchiveLocalOnly}
	for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody, contract.PartUpgradeClient, contract.PartUpgradeServer} {
		p := e.Parts[part]
		if p == nil {
			continue
		}
		tp := contract.TransactionPart{Part: part, CommittedBytes: 0, Segments: []contract.TransactionSegment{}, Gaps: p.Gaps}
		for _, s := range p.Segments {
			tp.CommittedBytes += s.Length
			tp.Segments = append(tp.Segments, contract.TransactionSegment{EvidenceID: s.EvidenceID, Index: s.Index, Offset: s.Offset, Length: s.Length})
		}
		tp.ContiguousBytes = p.contiguous()
		v.Parts = append(v.Parts, tp)
	}
	return v
}

func (p *txPart) contiguous() int64 {
	n := int64(0)
	for _, s := range p.Segments {
		if s.Offset != n {
			break
		}
		n += s.Length
	}
	return n
}

// ErrRangeUnavailable means the requested range is not committed.
var ErrRangeUnavailable = errors.New("requested range is not committed")

// TransactionBody streams the committed bytes [offset, offset+length) of a
// part, verifying each segment's digest as it is read. Bytes are served only
// from the contiguous prefix: a range starting in a gap or beyond what is
// committed fails with ErrRangeUnavailable. For a transaction recorded as
// one record, the record's blob is served.
func (s *Store) TransactionBody(target, requestID, part string, offset, length int64) (io.ReadCloser, int64, error) {
	e, err := s.Transaction(target, requestID)
	if err != nil {
		return nil, 0, err
	}
	if e == nil {
		return nil, 0, os.ErrNotExist
	}
	p := e.Parts[part]
	if p == nil || len(p.Segments) == 0 {
		if e.FinalEvidenceID == "" {
			return nil, 0, ErrRangeUnavailable
		}
		body, err := s.OpenBody(e.FinalEvidenceID, part)
		if err != nil {
			return nil, 0, err
		}
		return limitBody(body, body.Size, offset, length)
	}
	end := p.contiguous()
	if offset >= end && !(offset == 0 && end == 0) {
		return nil, 0, ErrRangeUnavailable
	}
	if length <= 0 || offset+length > end {
		length = end - offset
	}
	pr, pw := io.Pipe()
	go func() {
		var werr error
		for _, sg := range p.Segments {
			if sg.Offset+sg.Length <= offset || sg.Offset >= offset+length {
				continue
			}
			body, err := s.OpenBody(sg.EvidenceID, part)
			if err != nil {
				werr = err
				break
			}
			data, err := io.ReadAll(body)
			body.Close()
			if err != nil {
				werr = err
				break
			}
			lo, hi := max(offset, sg.Offset)-sg.Offset, min(offset+length, sg.Offset+sg.Length)-sg.Offset
			if _, err := pw.Write(data[lo:hi]); err != nil {
				werr = err
				break
			}
		}
		pw.CloseWithError(werr)
	}()
	return pr, length, nil
}

func limitBody(body *BodyReader, size, offset, length int64) (io.ReadCloser, int64, error) {
	if offset > size {
		body.Close()
		return nil, 0, ErrRangeUnavailable
	}
	if length <= 0 || offset+length > size {
		length = size - offset
	}
	if _, err := io.CopyN(io.Discard, body, offset); err != nil {
		body.Close()
		return nil, 0, err
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(body, length), body}, length, nil
}

// RecordBodyPrefix returns up to max bytes of a record's part: its blob, or
// for a segmented transaction record the committed segments in order.
func (t *Tx) RecordBodyPrefix(evidenceID string, rec *contract.ProducerRecord, part string, max int) ([]byte, error) {
	for _, b := range rec.Blobs {
		if b.Part == part {
			return t.BlobPrefix(evidenceID, part, max)
		}
	}
	if rec.HTTP == nil || rec.HTTP.RequestID == "" {
		return nil, nil
	}
	e, err := t.Transaction(rec.Identity.Target, rec.HTTP.RequestID)
	if err != nil || e == nil || e.Parts[part] == nil {
		return nil, err
	}
	var out []byte
	for _, sg := range e.Parts[part].Segments {
		if len(out) >= max || sg.Offset != int64(len(out)) {
			break
		}
		data, err := t.BlobPrefix(sg.EvidenceID, part, max-len(out))
		if err != nil {
			return nil, err
		}
		out = append(out, data...)
	}
	return out, nil
}

// RecordBodyPrefix is Tx.RecordBodyPrefix outside a transaction.
func (s *Store) RecordBodyPrefix(evidenceID string, rec *contract.ProducerRecord, part string, max int) (out []byte, err error) {
	err = s.View(func(tx *Tx) error {
		out, err = tx.RecordBodyPrefix(evidenceID, rec, part, max)
		return err
	})
	return out, err
}

// RecordBodyPrefixes reads a bounded ingest batch in one snapshot. It is an
// optional preparation input, never a receipt or authority decision. A caller
// must read and validate the current bytes again in the publishing transaction.
// Any error discards the entire speculative result.
func (s *Store) RecordBodyPrefixes(recs []*contract.ProducerRecord, part string, max int) (out [][]byte, err error) {
	if len(recs) > contract.MaxBatchRecords || max <= 0 || max > 64<<10 {
		return nil, errors.New("body preparation exceeds its bounded batch or prefix")
	}
	if len(recs) == 0 {
		return nil, nil
	}
	for _, rec := range recs {
		if rec == nil {
			return nil, errors.New("nil record in body preparation")
		}
	}
	err = s.View(func(tx *Tx) error {
		ids := make([]string, len(recs))
		staged := make([]string, len(recs))
		for i, rec := range recs {
			ids[i] = rec.Identity.EvidenceID()
			staged[i] = stagedKey(ids[i], part)
		}
		// Read only the selected part, not every request/response body or
		// every projection's inputs. BlobPrefix still performs authentication.
		tx.Prefetch(bucketStaged, staged)
		tx.Prefetch(bucketRecords, ids)
		var blobs []string
		for i, id := range ids {
			var sb stagedBlob
			found, err := tx.Get(bucketStaged, staged[i], &sb)
			if err != nil {
				return err
			}
			if found {
				blobs = append(blobs, sb.BlobID)
				continue
			}
			var rec recordEntry
			if _, err := tx.Get(bucketRecords, id, &rec); err != nil {
				return err
			}
			for _, b := range rec.Blobs {
				if b.Part == part {
					blobs = append(blobs, b.BlobID)
				}
			}
		}
		tx.Prefetch(bucketBodies, blobs)
		out = make([][]byte, len(recs))
		for i, rec := range recs {
			var err error
			out[i], err = tx.RecordBodyPrefix(ids[i], rec, part, max)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

var _ = fmt.Sprintf
