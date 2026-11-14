package store

import (
	"github.com/drost-ai/sentry/internal/catalog"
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

	native, err := t.nativeGroups()
	if err != nil {
		return 0, err
	}
	if t.groupAllocated == nil {
		count, ok := native.(catalog.GroupAllocationReader)
		if !ok {
			return 0, ErrIntegrity
		}
		n, err := count.AllocatedGroupCount()
		if err != nil {
			return 0, err
		}
		if n < 0 {
			return 0, ErrIntegrity
		}
		t.groupAllocated = &n
		t.groupExisting = map[string]bool{}
	}
	used := *t.groupAllocated
	for id := range t.groupCreates {
		exists, known := t.groupExisting[id]
		if !known {
			_, found, err := native.GroupState(id)
			if err != nil {
				return 0, err
			}
			exists = found
			t.groupExisting[id] = exists
		}
		if exists {
			continue
		}
		bucket, key := journalGroups, id
		if strings.HasPrefix(id, "eg_") && (strings.HasSuffix(id, "_r") || strings.HasSuffix(id, "_d") || strings.HasSuffix(id, "_t")) {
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
