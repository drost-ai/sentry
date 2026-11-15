package q01bench

import (
	"fmt"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
	"time"
)

const matureSeedSeconds int64 = 60

func matureSeedDurationSeconds(c config) int64 {
	if c.AgedProfile == "one-hour-reserve-v1" {
		return 600
	}
	return matureSeedSeconds
}
func matureProfileMatches(c config) bool {
	return c.AgedProfile == "" && c.RetentionSeconds == 60 && c.GroupBucketSeconds == 10 && c.GroupSlots == 256 || c.AgedProfile == "one-hour-reserve-v1" && c.RetentionSeconds == 3600 && c.GroupBucketSeconds == 300 && c.GroupSlots == 512
}

// This is a conservative metadata-only seed assessment under the unchanged
// periods that will be resumed. The currently disabled policy grants no expiry
// permission. Unknown/blocked readiness remains debt, never reserve work.
type matureDebt struct {
	At                     time.Time `json:"at"`
	RawDue                 uint64    `json:"raw_due"`
	DerivedDue             uint64    `json:"derived_due"`
	RawReady               uint64    `json:"raw_ready"`
	DerivedReady           uint64    `json:"derived_ready"`
	ExceptionMembers       uint64    `json:"exception_members"`
	RawPhysicalPending     uint64    `json:"raw_native_physical_pending_members"`
	DerivedPhysicalPending uint64    `json:"derived_native_physical_pending_members"`
	Allocated              int       `json:"allocated_slots"`
	Retired                int       `json:"retired_slots"`
	Capacity               int       `json:"capacity_slots"`
}

func (b *bench) matureDebtSnapshot() (matureDebt, error) {
	st := b.env.Store()
	cfg := st.GroupRetention()
	out := matureDebt{At: time.Now()}
	if cfg == nil {
		return out, fmt.Errorf("mature reserve requires grouped retention")
	}
	err := st.View(func(tx *store.Tx) error {
		var err error
		out.Allocated, out.Retired, out.Capacity, err = tx.GroupStorageUsage()
		if err != nil {
			return err
		}
		var groups []store.EvidenceGroup
		after := ""
		for {
			page, err := tx.EvidenceGroups(after, 256)
			if err != nil {
				return err
			}
			if len(groups)+len(page) >= 4096 {
				return fmt.Errorf("mature seed census exceeds its bounded registry limit")
			}
			groups = append(groups, page...)
			if len(page) < 256 {
				break
			}
			after = page[len(page)-1].ID
		}
		consumer := tx.GroupConsumerCheckpoint()
		floors := map[contract.EvidenceIdentity]uint64{}
		for _, g := range groups {
			if g.Target != testenv.Target {
				continue
			}
			if g.Exceptions > g.Count || g.PendingCustody > g.Count {
				return store.ErrIntegrity
			}
			if g.RawRetiredAt != nil && !g.RawCollected {
				out.RawPhysicalPending += g.Count
			}
			if g.DerivedRetiredAt != nil && !g.DerivedCollected {
				out.DerivedPhysicalPending += g.Count
			}
			if g.SealedAt == nil || g.Count == 0 {
				continue
			}
			ordinary := g.Count - g.Exceptions
			out.ExceptionMembers += g.Exceptions
			rawDue := g.RawRetiredAt == nil && !out.At.Before(g.SealedAt.Add(time.Duration(max(cfg.RawSeconds, b.cfg.RetentionSeconds))*time.Second))
			derivedDue := g.DerivedRetiredAt == nil && !out.At.Before(g.SealedAt.Add(time.Duration(max(cfg.DerivedSeconds, b.cfg.RetentionSeconds))*time.Second))
			if rawDue {
				out.RawDue += g.Count
			}
			if derivedDue {
				out.DerivedDue += ordinary
			}
			// A protected group might need a replacement proof before retirement.
			// Exclude the whole group from proved-ready seed rather than scan owners.
			custodyReady := g.PendingCustody == 0
			if (rawDue || derivedDue) && g.SealedCustody() {
				custodyReady, err = tx.GroupCustodyReady(g.ID)
				if err != nil {
					return err
				}
			}
			rawReady := rawDue && custodyReady && consumer >= g.JournalThrough && g.Exceptions == 0
			if rawReady {
				out.RawReady += ordinary
			}
			// Raw retirement does not prove the native derived partition ready:
			// excluded members may still pin an unfinished claim's proof.
			if !derivedDue || g.SealedCustody() && !custodyReady || g.Exceptions > 0 || consumer < g.JournalThrough || g.RawRetiredAt == nil && !rawReady {
				continue
			}
			if len(g.Sources) == 0 {
				return store.ErrIntegrity
			}
			settled := true
			for _, src := range g.Sources {
				identity := src.Identity
				identity.Sequence = 0
				floor, ok := floors[identity]
				if !ok {
					floor, err = tx.ReplayFloor(identity)
					if err != nil {
						return err
					}
					floors[identity] = floor
				}
				if floor < src.Last {
					settled = false
				}
			}
			if settled {
				out.DerivedReady += ordinary
			}
		}
		return nil
	})
	return out, err
}

// assessMatureReserve uses only confirmed whole-operation spans contained in
// the measured interval. End censuses are timestamped diagnostics, never credit.
// Native sensor members and global logical records have separate denominators.
func assessMatureReserve(initial matureDebt, incoming, sensorIncoming uint64, done retirementWindow) (map[string]any, error) {
	if incoming == 0 || sensorIncoming == 0 || incoming > ^uint64(0)/6 || sensorIncoming > ^uint64(0)/6 {
		return nil, fmt.Errorf("invalid reserve input population")
	}
	required := incoming + (incoming+4)/5
	nativeRequired := sensorIncoming + (sensorIncoming+4)/5
	seed := (incoming + 4) / 5
	result := map[string]any{"incoming_global_denominator": incoming, "incoming_sensor_denominator": sensorIncoming, "required_logical_each_phase": required, "required_native_sensor_each_phase": nativeRequired, "required_initial_ready_each_phase": seed, "completed_whole_operations": done, "initial_ready_census": initial, "logical_and_native_reserve_pass": false, "scope": "confirmed full spans inside [T0, plannedT1); native members dropped are not global erasure or PostgreSQL vacuum/WAL qualification"}
	if initial.RawReady < seed || initial.DerivedReady < seed {
		return result, fmt.Errorf("initial raw or derived proved-ready seed is insufficient")
	}
	if done.LogicalRaw < required || done.LogicalDerived < required {
		return result, fmt.Errorf("logical raw or derived retirement did not reach twenty percent reserve")
	}
	if done.NativeRaw < nativeRequired || done.NativeDerived < nativeRequired {
		return result, fmt.Errorf("native raw or derived sensor collection did not reach twenty percent reserve")
	}
	result["logical_and_native_reserve_pass"] = true
	return result, nil
}

// assessHTTPGroupReserve asks of the members of collected HTTP evidence
// groups what assessMatureReserve asks of sensor members: whole drops inside
// the measured interval covering the HTTP input plus twenty percent, for the
// raw and the derived side separately.
func assessHTTPGroupReserve(httpIncoming uint64, done retirementWindow) (map[string]any, error) {
	if httpIncoming == 0 || httpIncoming > ^uint64(0)/6 {
		return nil, fmt.Errorf("invalid HTTP reserve input population")
	}
	required := httpIncoming + (httpIncoming+4)/5
	result := map[string]any{"incoming_http_denominator": httpIncoming, "required_native_http_each_phase": required, "native_http_raw_members_dropped": done.NativeHTTPRaw, "native_http_derived_members_dropped": done.NativeHTTPDerived, "native_http_reserve_pass": false,
		"scope": "confirmed whole group drops inside [T0, plannedT1); harness assessment only, the independent assessor does not read this population yet"}
	if done.NativeHTTPRaw < required || done.NativeHTTPDerived < required {
		return result, fmt.Errorf("native raw or derived HTTP group collection did not reach twenty percent reserve")
	}
	result["native_http_reserve_pass"] = true
	return result, nil
}

func warmWriterSampleLimit(c config) int {
	limit := 7201
	if earlyOperatorCohort(c) && c.OperatorProfile != "" {
		limit += 120
		if c.AgedProfile == "one-hour-reserve-v1" {
			limit += int(matureSeedDurationSeconds(c))
		}
	}
	return limit
}
