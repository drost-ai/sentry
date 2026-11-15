package retention

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

type historyCursor struct {
	Principal               string `json:"principal"`
	Incarnation             string `json:"incarnation"`
	Target, Producer, Epoch string
	Sequence                uint64
	Phase                   int
	After                   string
	Witness                 string
}

func (m *Metadata) cursor(c historyCursor) string {
	raw, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(raw) + "." + m.st.MAC([]byte("metadata-history-cursor"), raw)
}
func (m *Metadata) decodeCursor(token string) (historyCursor, error) {
	var c historyCursor
	parts := strings.Split(token, ".")
	if len(parts) != 2 || len(token) > 2048 {
		return c, contract.Errorf(contract.ErrCursorInvalid, "invalid metadata cursor")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return c, contract.Errorf(contract.ErrCursorInvalid, "invalid metadata cursor")
	}
	want := m.st.MAC([]byte("metadata-history-cursor"), raw)
	if subtle.ConstantTimeCompare([]byte(want), []byte(parts[1])) != 1 || json.Unmarshal(raw, &c) != nil || c.Phase < 0 || c.Phase > 2 {
		return c, contract.Errorf(contract.ErrCursorInvalid, "invalid metadata cursor")
	}
	if c.Incarnation != m.st.Incarnation() {
		return c, contract.Errorf(contract.ErrCursorExpired, "metadata cursor belongs to another restore history")
	}
	return c, nil
}

// History queries exact retained membership under the same target read
// authority as other projected evidence. Custodians use their retention grant.
// Pagination is bounded, signed and bound to principal, identity and restore.
func (m *Metadata) History(p contract.Principal, q contract.MetadataHistoryQuery) (out contract.MetadataHistory, err error) {
	if !contract.ValidName(q.Target) || !contract.ValidName(q.Producer) || !contract.ValidEpoch(q.Epoch) || q.Sequence == 0 {
		return out, contract.Errorf(contract.ErrInvalidRequest, "invalid source identity")
	}
	out = contract.MetadataHistory{Format: contract.FormatMetadataHistory, Target: q.Target, Producer: q.Producer, Epoch: q.Epoch, Sequence: q.Sequence, RestoreIncarnation: m.st.Incarnation(), Receipts: []contract.DeletionReceipt{}}
	id := contract.EvidenceIdentity{Installation: m.st.Installation(), Target: q.Target, Producer: q.Producer, Epoch: q.Epoch, Sequence: q.Sequence}
	cur := historyCursor{Principal: p.PrincipalID, Incarnation: m.st.Incarnation(), Target: q.Target, Producer: q.Producer, Epoch: q.Epoch, Sequence: q.Sequence}
	startCursor, startOut := cur, out
	err = m.st.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		cur, out = startCursor, startOut
		scope, err := auth.LoadScope(tx, p, m.st.Now())
		if err != nil {
			return err
		}
		if p.Role == contract.RoleCustodian {
			if _, err := scope.RequireCapability(q.Target, contract.CapRetentionAdminister); err != nil {
				return err
			}
		} else if err := scope.RequireTarget(q.Target); err != nil {
			return err
		}
		if q.Cursor != "" {
			cur, err = m.decodeCursor(q.Cursor)
			if err != nil {
				return err
			}
			if cur.Principal != p.PrincipalID || cur.Target != q.Target || cur.Producer != q.Producer || cur.Epoch != q.Epoch || cur.Sequence != q.Sequence {
				return contract.Errorf(contract.ErrCursorInvalid, "metadata cursor has another scope")
			}
		}
		floor, err := tx.ReplayFloor(id)
		if err != nil {
			return err
		}
		out.ReplayFloor = floor
		record, err := tx.MetadataRecord(id.EvidenceID())
		if err != nil {
			return err
		}
		committed := record.Found
		if record.Found && record.Target != q.Target {
			return errors.New("metadata record belongs to another target")
		}
		for _, phase := range []string{KindRaw, KindDerived} {
			r, err := doneReceipt(tx, id, phase)
			if err != nil {
				return err
			}
			if r != nil {
				committed = true
				if q.Cursor == "" {
					out.Receipts = append(out.Receipts, *r)
				}
				cur.Witness = r.ReceiptID
			}
		}
		if cur.Witness != "" {
			witness, err := readReceipt(tx, cur.Witness)
			if err != nil {
				return err
			}
			if witness != nil {
				if witness.Target != q.Target || witness.Producer != q.Producer || witness.Epoch != q.Epoch || !containsSequence(witness, q.Sequence) {
					return errors.New("metadata cursor witness is inconsistent")
				}
				committed = true
			} else {
				cur.Witness = ""
			}
		}
		// Cancelled attempts can overlap. Scan at most256 index entries per
		// page and never infer absence from an unfinished search.
		scanned := 0
		more := false
		phases := []string{KindRaw, KindDerived}
		for cur.Phase < len(phases) {
			phase := phases[cur.Phase]
			prefix := rangePrefix(id, phase, contract.IntentCancelled)
			at := prefix + fmt.Sprintf("%016x", q.Sequence) + "\xff"
			if cur.After != "" {
				if !strings.HasPrefix(cur.After, prefix) {
					return contract.Errorf(contract.ErrCursorInvalid, "invalid metadata cursor position")
				}
				at = cur.After
			}
			after := cur.After
			if err := tx.ForEachReverseFrom(receiptRangeBucket, prefix, at, func(k string, raw []byte) error {
				if k == after {
					return nil
				}
				if scanned == 256 || len(out.Receipts) == 32 {
					more = true
					return store.ErrStop
				}
				scanned++
				cur.After = k
				var idx receiptRange
				if err := json.Unmarshal(raw, &idx); err != nil {
					return err
				}
				if idx.To < q.Sequence {
					return nil
				}
				r, err := readReceipt(tx, idx.Receipt)
				if err != nil {
					return err
				}
				if r == nil || !sameReceiptScope(r, id, phase, contract.IntentCancelled) || !containsSequence(r, q.Sequence) {
					return errors.New("cancelled receipt index is inconsistent")
				}
				out.Receipts = append(out.Receipts, *r)
				committed = true
				cur.Witness = r.ReceiptID
				return nil
			}); err != nil {
				return err
			}
			if more {
				break
			}
			cur.Phase++
			cur.After = ""
		}
		absent, err := tx.SettledAbsentAt(id)
		if err != nil {
			return err
		}
		if absent != nil && (committed || q.Sequence > floor) {
			return errors.New("settled absence contradicts retained history")
		}
		switch {
		case committed:
			out.State = "committed"
			out.EvidenceID = id.EvidenceID()
		case absent != nil:
			out.State = "settled_absent"
			out.Absent = absent
		case more:
			out.State = "partial"
		case q.Sequence <= floor:
			out.State = "retired_history"
		default:
			out.State = "unsettled"
		}
		if more {
			out.NextCursor = m.cursor(cur)
		}
		return nil
	})
	return
}
