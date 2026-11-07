package store

import (
	"encoding/json"

	"github.com/drost-ai/sentry/internal/contract"
)

const groupSettlementWait = "group_settlement_wait"
const groupSettlementWake = "group_settlement_wake"

type groupSettlementWaiter struct {
	Source contract.EvidenceIdentity `json:"source"`
	Group  string                    `json:"group"`
	Last   uint64                    `json:"required_floor"`
}

func settlementWaitKey(source contract.EvidenceIdentity, last uint64, group string) string {
	return sourceBoundsKey(source) + "\x00" + seqKey(last) + "\x00" + group
}

// Register only an actual blocked group/source pair, not every member. A
// settlement and its wake commit together. Repeated blocked attempts do not
// rewrite an identical waiter, and all wake consequences recheck current state.
func (t *Tx) waitForGroupSettlement(g *EvidenceGroup, source GroupSource) error {
	key := settlementWaitKey(source.Identity, source.Last, g.ID)
	if t.GetRaw(groupSettlementWait, key) != nil {
		return t.err
	}
	return t.Put(groupSettlementWait, key, groupSettlementWaiter{Source: source.Identity, Group: g.ID, Last: source.Last})
}

func (t *Tx) clearGroupSettlementWaiters(g *EvidenceGroup) error {
	for _, source := range g.Sources {
		key := settlementWaitKey(source.Identity, source.Last, g.ID)
		if t.GetRaw(groupSettlementWait, key) != nil {
			if err := t.Delete(groupSettlementWait, key); err != nil {
				return err
			}
		}
	}
	return t.err
}

// DrainGroupSettlementWakes is bounded by waiter count, not member count or
// the whole group registry. Wake rows and partial progress survive restart.
// It merely advances due hints: retirement still checks every current guard.
func (t *Tx) DrainGroupSettlementWakes(limit int, authorize func(*Tx) error) error {
	if limit < 1 || limit > 256 || authorize == nil {
		return ErrIntegrity
	}
	if err := authorize(t); err != nil {
		return err
	}
	var sources []contract.EvidenceIdentity
	if err := t.ForEach(groupSettlementWake, "", "", func(key string, raw []byte) error {
		var source contract.EvidenceIdentity
		if err := json.Unmarshal(raw, &source); err != nil {
			return err
		}
		if source.Installation != t.s.inst || sourceBoundsKey(source) != key {
			return ErrIntegrity
		}
		sources = append(sources, source)
		if len(sources) >= limit {
			return ErrStop
		}
		return nil
	}); err != nil {
		return err
	}
	used := 0
	for _, source := range sources {
		if used >= limit {
			break
		}
		floor, err := t.ReplayFloor(source)
		if err != nil {
			return err
		}
		prefix := sourceBoundsKey(source) + "\x00"
		if err := t.ForEach(groupSettlementWait, prefix, "", func(key string, raw []byte) error {
			var waiter groupSettlementWaiter
			if err := json.Unmarshal(raw, &waiter); err != nil {
				return err
			}
			if waiter.Source.Installation != t.s.inst || sourceBoundsKey(waiter.Source) != sourceBoundsKey(source) || key != settlementWaitKey(waiter.Source, waiter.Last, waiter.Group) {
				return ErrIntegrity
			}
			if waiter.Last > floor {
				return ErrStop
			}
			if err := t.ScheduleEvidenceGroup(waiter.Group, t.s.clock()); err != nil {
				return err
			}
			if err := t.Delete(groupSettlementWait, key); err != nil {
				return err
			}
			used++
			if used >= limit {
				return ErrStop
			}
			return nil
		}); err != nil {
			return err
		}
		if used < limit {
			if err := t.Delete(groupSettlementWake, sourceBoundsKey(source)); err != nil {
				return err
			}
		}
	}
	return nil
}
