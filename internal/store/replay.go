package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

// bucketSettledAbsent keeps the absent intervals producers declared when
// settling (docs/metadata-lifecycle.md section 2.5): epoch key \x00
// seqKey(first sequence) -> absentRecord. They are source-asserted loss:
// records the producer will never send, not evidence that nothing
// happened.
const bucketSettledAbsent = "settled_absent"

// Accepted keys are immutable within a source, epoch and restore history.
// Legacy v1 bindings have no expiry. V2 uses only the latest epoch receipt
// and a canonical prefix key; it never adds rows to this bucket.
const bucketSettlementKeys = "settlement_keys"

type settlementResult struct {
	Digest  string                     `json:"digest"`
	Receipt contract.SettlementReceipt `json:"receipt"`
}

// settlementChunk bounds the record rows one settlement reads at a time.
const settlementChunk = 1024

// epochEntry is a producer epoch's catalog row: the public epoch, and its
// replay fence once its producer has settled it. An epoch never settled
// has none and keeps the original semantics.
type epochEntry struct {
	contract.ProducerEpoch
	MetadataVersion       int          `json:"metadata_version,omitempty"`
	LegacyMetadataThrough uint64       `json:"legacy_metadata_through,omitempty"`
	Replay                *replayState `json:"replay,omitempty"`
}

// markMetadata bounds identity backfill to sequences that predate schema5.
// Every path that advances an existing epoch stamps this before its counter.
func (e *epochEntry) markMetadata() {
	if e.MetadataVersion < 5 {
		e.MetadataVersion = 5
		e.LegacyMetadataThrough = e.LastSequence
	}
}

// replayState is an epoch's replay fence. Floor is its verified settled
// prefix: every sequence at or below it was committed or declared absent
// by its producer when the settlement was recorded. Incarnation is the
// restore incarnation it was recorded under; a restore rewinds the floor
// with the rows it fences. LastKey, LastDigest and the counts answer an
// idempotent retry of the last experimental schema-3 settlement. Schema 4
// retains every accepted v1 key in bucketSettlementKeys. Schema8 stores the
// explicit format of the latest result; v2 results live only in this row.
type replayState struct {
	KeyHistoryComplete bool      `json:"key_history_complete,omitempty"`
	Floor              uint64    `json:"floor"`
	Incarnation        string    `json:"restore_incarnation,omitempty"`
	Revision           int       `json:"revision"`
	SettledAt          time.Time `json:"settled_at"`
	LastFormat         string    `json:"last_format,omitempty"`
	LastKey            string    `json:"last_key"`
	LastDigest         string    `json:"last_digest"`
	Committed          uint64    `json:"last_committed"`
	Absent             uint64    `json:"last_absent"`
}

// absentRecord is one declared-absent interval as recorded.
type absentRecord struct {
	contract.AbsentInterval
	Principal   string    `json:"principal"`
	Incarnation string    `json:"restore_incarnation,omitempty"`
	Revision    int       `json:"revision"`
	SettledAt   time.Time `json:"settled_at"`
}

// public is the epoch as the API shows it.
func (e epochEntry) public() contract.ProducerEpoch {
	out := e.ProducerEpoch
	if e.Replay != nil {
		out.ReplayFloor = e.Replay.Floor
	}
	return out
}

// fences reports whether a sequence lies in the settled prefix.
func (r *replayState) fences(seq uint64) bool { return r != nil && seq <= r.Floor }

// belowFloor is the terminal-history answer to a record at or below its
// epoch's replay floor that holds no row: it is never committed, and no
// ordinary receipt (which means committed, local-durable content) answers
// it.
func (r *replayState) belowFloor(incarnation string) error {
	return contract.Errorf(contract.ErrReplayBelowFloor, "the sequence lies in its epoch's settled history and holds no record; this submission was not committed").
		WithDetail("history_format", contract.FormatTerminalHistory).WithDetail("history", "settled").
		WithDetail("replay_floor", strconv.FormatUint(r.Floor, 10)).WithDetail("restore_incarnation", incarnation)
}

func settlementDigest(req contract.ProducerSettlement) string {
	data, _ := json.Marshal(req)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Settle records a producer's settlement of one of its epochs
// (docs/metadata-lifecycle.md sections 2.4 and 2.5). The epoch must be
// registered for the binding; the settlement must name the platform's
// current restore incarnation; settled_through never moves backwards.
// Every sequence of the newly settled span is checked against the
// catalog: committed (its row exists, a tombstone included) or declared
// absent, never both. A retry with the same key and body gets the same
// receipt.
func (s *Store) Settle(b ProducerBinding, req contract.ProducerSettlement) (contract.SettlementReceipt, error) {
	if err := req.Validate(); err != nil {
		return contract.SettlementReceipt{}, err
	}
	bounded := req.Format == contract.FormatProducerSettlementV2
	digest := settlementDigest(req)
	var out contract.SettlementReceipt
	err := s.UpdateLane(catalog.LaneIngest, func(tx *Tx) error {
		key := epochKey(b, req.Epoch)
		var e epochEntry
		if found, err := tx.Get(bucketEpochs, key, &e); err != nil {
			return err
		} else if !found {
			return contract.Errorf(contract.ErrConflict, "epoch is not registered for this producer").WithDetail("reason", "epoch_unregistered")
		}
		incarnation := s.Incarnation()
		if req.RestoreIncarnation != incarnation {
			return contract.Errorf(contract.ErrConflict, "the settlement names another restore incarnation: reconcile with the restored history first").
				WithDetail("reason", "stale_incarnation").WithDetail("restore_incarnation", incarnation)
		}
		cur := e.Replay
		if cur == nil {
			cur = &replayState{}
		}
		receipt := func(duplicate bool) contract.SettlementReceipt {
			return contract.SettlementReceipt{Format: contract.FormatSettlementReceipt, Epoch: req.Epoch, ReplayFloor: cur.Floor, RestoreIncarnation: incarnation,
				Revision: cur.Revision, Committed: cur.Committed, Absent: cur.Absent, SettledAt: cur.SettledAt, Duplicate: duplicate}
		}
		keyFor := func(id string) string { return key + "\x00" + incarnation + "\x00" + id }
		// Preserve the only recoverable result of an experimental schema-3
		// epoch. Never invent the earlier key bindings that build discarded.
		if cur.LastKey != "" && cur.LastFormat != contract.FormatProducerSettlementV2 && cur.Incarnation == incarnation {
			var previous settlementResult
			if found, err := tx.Get(bucketSettlementKeys, keyFor(cur.LastKey), &previous); err != nil {
				return err
			} else if !found {
				if err := tx.Put(bucketSettlementKeys, keyFor(cur.LastKey), settlementResult{Digest: cur.LastDigest, Receipt: receipt(false)}); err != nil {
					return err
				}
			}
		}

		if bounded {
			if cur.LastFormat == contract.FormatProducerSettlementV2 && cur.LastKey == req.IdempotencyKey && cur.Incarnation == incarnation {
				if cur.LastDigest != digest {
					return contract.Errorf(contract.ErrIdempotencyConflict, "the idempotency key was used for a different settlement")
				}
				out = receipt(true)
				return nil
			}
		} else {
			var previous settlementResult
			if found, err := tx.Get(bucketSettlementKeys, keyFor(req.IdempotencyKey), &previous); err != nil {
				return err
			} else if found {
				if previous.Digest != digest {
					return contract.Errorf(contract.ErrIdempotencyConflict, "the idempotency key was used for a different settlement")
				}
				out = previous.Receipt
				out.Duplicate = true
				return nil
			}
		}

		if cur.Revision > 0 && cur.Incarnation == incarnation && !cur.KeyHistoryComplete {
			return contract.Errorf(contract.ErrConflict, "the experimental schema-3 epoch did not retain all settlement keys; its existing fence is kept, but further settlement needs a new epoch or explicit restore-history reconciliation").
				WithDetail("reason", "settlement_history_unavailable")
		}

		if bounded && req.SettledThrough <= cur.Floor {
			return contract.Errorf(contract.ErrConflict, "this closed prefix is outside retained settlement receipt history; reconcile with current producer state").WithDetail("reason", "settlement_receipt_unavailable").WithDetail("replay_floor", strconv.FormatUint(cur.Floor, 10)).WithDetail("restore_incarnation", incarnation)
		}
		remember := func(r contract.SettlementReceipt) error {
			out = r
			if bounded {
				return nil
			}
			return tx.Put(bucketSettlementKeys, keyFor(req.IdempotencyKey), settlementResult{Digest: digest, Receipt: r})
		}
		switch {
		case req.SettledThrough < cur.Floor:
			return contract.Errorf(contract.ErrConflict, "settled_through is below the epoch's replay floor").
				WithDetail("reason", "settlement_regression").WithDetail("replay_floor", strconv.FormatUint(cur.Floor, 10))
		case req.SettledThrough == cur.Floor && len(req.Absent) == 0:
			return remember(receipt(true))
		case len(req.Absent) > 0 && req.Absent[0].From <= cur.Floor:
			return contract.Errorf(contract.ErrConflict, "an absent interval lies at or below the replay floor").
				WithDetail("reason", "settlement_regression").WithDetail("replay_floor", strconv.FormatUint(cur.Floor, 10))
		case req.SettledThrough-cur.Floor > contract.MaxSettlementSpan:
			return contract.Errorf(contract.ErrInvalidRequest, "one settlement closes at most %d sequences", contract.MaxSettlementSpan).
				WithDetail("replay_floor", strconv.FormatUint(cur.Floor, 10))
		}
		committed, absent, err := tx.verifySettlement(b, req, cur.Floor)
		if err != nil {
			return err
		}
		now := s.clock()
		revision := cur.Revision + 1
		for _, a := range req.Absent {
			if err := tx.Put(bucketSettledAbsent, key+"\x00"+seqKey(a.From), absentRecord{AbsentInterval: a, Principal: b.Principal,
				Incarnation: incarnation, Revision: revision, SettledAt: now}); err != nil {
				return err
			}
		}
		cur = &replayState{KeyHistoryComplete: true, Floor: req.SettledThrough, Incarnation: incarnation, Revision: revision, SettledAt: now,
			LastFormat: req.Format, LastKey: req.IdempotencyKey, LastDigest: digest, Committed: committed, Absent: absent}
		e.markMetadata()
		e.Replay = cur
		if err := tx.Put(bucketEpochs, key, e); err != nil {
			return err
		}
		if s.groupRetention != nil {
			source := contract.EvidenceIdentity{Installation: s.inst, Target: b.Target, Producer: b.Producer, Epoch: req.Epoch}
			if err := tx.Put(groupSettlementWake, sourceBoundsKey(source), source); err != nil {
				return err
			}
		}
		if err := tx.Audit(contract.AuditEntry{Principal: b.Principal, Operation: "producer.settlement", Target: b.Target, Subject: req.Epoch, Outcome: "allowed",
			Reason: fmt.Sprintf("settled through %d (revision %d): %d committed, %d declared absent", req.SettledThrough, revision, committed, absent)}); err != nil {
			return err
		}
		return remember(receipt(false))
	})
	return out, err
}

// verifySettlement checks each sequence of (floor, settled_through]
// against the catalog, in bounded chunks: a committed one has its row (the
// ID its identity derives); a declared-absent one has none. It returns how
// many of each.
func (t *Tx) verifySettlement(b ProducerBinding, req contract.ProducerSettlement, floor uint64) (committed, absent uint64, err error) {
	ai := 0
	var missing []struct {
		From uint64 `json:"from_sequence"`
		To   uint64 `json:"to_sequence"`
	}
	var firstMissing uint64
	for start := floor + 1; start <= req.SettledThrough; {
		end := start + min(uint64(settlementChunk)-1, req.SettledThrough-start)
		ids := make([]string, 0, end-start+1)
		for seq := start; seq <= end; seq++ {
			ids = append(ids, contract.EvidenceIdentity{Installation: t.s.inst, Target: b.Target, Producer: b.Producer, Epoch: req.Epoch, Sequence: seq}.EvidenceID())
		}
		t.Prefetch(bucketRecords, ids)
		for i, id := range ids {
			seq := start + uint64(i)
			for ai < len(req.Absent) && req.Absent[ai].To < seq {
				ai++
			}
			declared := ai < len(req.Absent) && req.Absent[ai].From <= seq
			row := t.GetRaw(bucketRecords, id)
			if t.err != nil {
				return 0, 0, t.err
			}
			switch {
			case row != nil && declared:
				return 0, 0, contract.Errorf(contract.ErrConflict, "sequence %d is declared absent but was committed", seq).
					WithDetail("reason", "settlement_contradicts_commit").WithDetail("sequence", strconv.FormatUint(seq, 10))
			case row == nil && !declared:
				if firstMissing == 0 {
					firstMissing = seq
				}
				if len(missing) > 0 && missing[len(missing)-1].To == seq-1 {
					missing[len(missing)-1].To = seq
				} else if len(missing) < contract.MaxAbsentIntervals {
					missing = append(missing, struct {
						From uint64 `json:"from_sequence"`
						To   uint64 `json:"to_sequence"`
					}{seq, seq})
				}
			case row != nil:
				committed++
			default:
				absent++
			}
		}
		if end == req.SettledThrough {
			break
		}
		start = end + 1
	}
	if firstMissing != 0 {
		data, _ := json.Marshal(missing)
		return 0, 0, contract.Errorf(contract.ErrConflict, "sequence %d is neither committed nor declared absent: it may still be pending", firstMissing).
			WithDetail("reason", "settlement_incomplete").WithDetail("sequence", strconv.FormatUint(firstMissing, 10)).WithDetail("missing_intervals", string(data))
	}
	return committed, absent, nil
}

// SettledAbsent lists the absent intervals settled for one epoch, in
// sequence order.
func (s *Store) SettledAbsent(b ProducerBinding, epoch string) ([]contract.AbsentInterval, error) {
	var out []contract.AbsentInterval
	err := s.View(func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		out = out[:0]
		return tx.ForEach(bucketSettledAbsent, epochKey(b, epoch)+"\x00", "", func(_ string, raw []byte) error {
			var r absentRecord
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			out = append(out, r.AbsentInterval)
			return nil
		})
	})
	return out, err
}
