package store

import (
	"github.com/drost-ai/sentry/internal/contract"
	"strings"
)

const groupControlReserve = 8

// GroupStorageUsage counts bounded native slots, not all retained summary
// history. Retired-but-uncollected groups still occupy their physical slot.
func (t *Tx) GroupStorageUsage() (allocated, retired, capacity int, err error) {
	if t.s.groupRetention == nil {
		return
	}
	capacity = t.s.groupRetention.Slots
	g, err := t.nativeGroups()
	if err != nil {
		return
	}
	states, err := g.Groups(true)
	if err != nil {
		return
	}
	for _, s := range states {
		allocated++
		if s.Retired {
			retired++
		}
	}
	return
}

// GroupConsumerCheckpoint is the current transaction's minimum protected
// consumer checkpoint, also used by the authoritative retirement guard.
func (t *Tx) GroupConsumerCheckpoint() uint64 { return t.protectedFloor() }

// Free-group estimates are transaction-local admission accelerators. Native
// slot ownership remains authoritative and rejects races rather than reusing
// live data. Savepoint-discarded creation markers do not reserve capacity.
func (t *Tx) freeGroupSlots() (int, error) {
	if t.s.groupRetention == nil {
		return 0, nil
	}
	if t.groupExisting == nil {
		native, err := t.nativeGroups()
		if err != nil {
			return 0, err
		}
		groups, err := native.Groups(true)
		if err != nil {
			return 0, err
		}
		t.groupExisting = map[string]bool{}
		for _, g := range groups {
			t.groupExisting[g.ID] = true
		}
	}
	used := len(t.groupExisting)
	for id := range t.groupCreates {
		if t.groupExisting[id] {
			continue
		}
		bucket, key := journalGroups, id
		if strings.HasPrefix(id, "eg_") && (strings.HasSuffix(id, "_r") || strings.HasSuffix(id, "_d")) {
			bucket = evidenceGroups
			key = id[:len(id)-2]
		}
		if entry := t.ov.writes[bucket][key]; entry != nil && !entry.deleted {
			used++
		}
	}
	return max(0, t.s.groupRetention.Slots-used), nil
}
func (t *Tx) requireGroupSlots(n, reserve int) error {
	free, err := t.freeGroupSlots()
	if err != nil {
		return err
	}
	if free < n+reserve {
		return contract.Errorf(contract.ErrUnavailable, "group storage is full; keep the outbox and retry after retention/consumer progress or repair the configured capacity").WithDetail("reason", "group_capacity")
	}
	return nil
}
