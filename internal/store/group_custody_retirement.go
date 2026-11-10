package store

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func (t *Tx) retireNativeCustodyGroup(g *EvidenceGroup, rawPeriod, derivedPeriod int64, authorize func(*Tx) error) (out GroupRetirement, err error) {
	if g.SealedAt == nil {
		out.Deferred = "membership_open"
		return out, nil
	}
	var cfg GroupRetention
	found, err := t.Get(evidenceGroupConfig, "current", &cfg)
	if err != nil {
		return out, err
	}
	if !found {
		return out, ErrIntegrity
	}
	if err := cfg.Validate(); err != nil {
		return out, err
	}
	cfg.RawSeconds = max(cfg.RawSeconds, rawPeriod)
	cfg.DerivedSeconds = max(cfg.DerivedSeconds, derivedPeriod)
	now := t.s.clock()
	if g.RawRetiredAt == nil {
		if now.Before(g.SealedAt.Add(time.Duration(cfg.RawSeconds) * time.Second)) {
			out.Deferred = "raw_period"
			return out, nil
		}
		h, err := t.GroupCustodySeal(g.ID)
		if err != nil {
			return out, err
		}
		state, err := t.custodyCoverage(h)
		if err != nil {
			return out, err
		}
		if state.Committed+state.Excluded != g.Count {
			out.Deferred = "pending_custody"
			return out, nil
		}
		if t.protectedFloor() < g.JournalThrough {
			out.Deferred = "consumer"
			return out, nil
		}
		exceptions, err := t.groupExceptionsFor(g)
		if err != nil {
			return out, err
		}
		// Materialize at most one sparse exception in a separate commit. Its
		// ordinary record/custody must exist before generic exception copying;
		// a same-transaction record override cannot pass the sealed-base fence.
		// The reservation includes full local bytes. Metadata-only raw expiry
		// is atomic with its verified copy and rechecks the current period.
		for _, x := range exceptions {
			for _, prepare := range t.s.groupExceptionMaterialize {
				done, err := prepare(t, x.EvidenceID)
				if err != nil {
					return out, err
				}
				if done {
					// Materialization invokes registered callbacks. Reload the
					// owners they may have added before any destructive step.
					var current GroupException
					found, err := t.Get(groupExceptions, g.ID+"\x00"+x.EvidenceID, &current)
					if err != nil {
						return out, err
					}
					if !found || current.Group != g.ID || current.EvidenceID != x.EvidenceID || len(current.Owners) == 0 {
						return out, catalog.ErrGroupChanged
					}
					protection, _ := json.Marshal(current)
					if err := t.copyGroupException(g, current); err != nil {
						return out, err
					}
					if err := authorize(t); err != nil {
						return out, err
					}
					var final GroupException
					found, err = t.Get(groupExceptions, g.ID+"\x00"+x.EvidenceID, &final)
					if err != nil {
						return out, err
					}
					finalProtection, _ := json.Marshal(final)
					if !found || !bytes.Equal(finalProtection, protection) {
						return out, catalog.ErrGroupChanged
					}
					var latest GroupRetention
					found, err = t.Get(evidenceGroupConfig, "current", &latest)
					if err != nil {
						return out, err
					}
					if !found {
						return out, ErrIntegrity
					}
					if err := latest.Validate(); err != nil {
						return out, err
					}
					if t.s.clock().Before(g.SealedAt.Add(time.Duration(max(latest.RawSeconds, rawPeriod)) * time.Second)) {
						return out, catalog.ErrGroupChanged
					}
					out.Deferred = "protected_archive_copy"
					return out, nil
				}
			}
		}
		protectedSnapshot, _ := json.Marshal(exceptions)
		for _, prepare := range t.s.groupRawPrepare {
			ready, err := prepare(t, g, exceptions)
			if err != nil {
				return out, err
			}
			if !ready {
				out.Deferred = "protected_archive_copy"
				return out, nil
			}
		}
		currentGroup, err := t.EvidenceGroup(g.ID)
		if err != nil {
			return out, err
		}
		if currentGroup == nil {
			return out, ErrIntegrity
		}
		currentExceptions, err := t.groupExceptionsFor(currentGroup)
		if err != nil {
			return out, err
		}
		protectedNow, _ := json.Marshal(currentExceptions)
		if !bytes.Equal(protectedNow, protectedSnapshot) {
			out.Deferred = "protection_changed"
			return out, nil
		}
		if t.protectedFloor() < currentGroup.JournalThrough {
			out.Deferred = "consumer"
			return out, nil
		}
		g = currentGroup
		// Hooks may materialize protected records and alter their cell ownership.
		// Re-read the complete authority before making raw bytes unavailable.
		h, err = t.GroupCustodySeal(g.ID)
		if err != nil {
			return out, err
		}
		state, err = t.custodyCoverage(h)
		if err != nil {
			return out, err
		}
		if state.Committed+state.Excluded != g.Count {
			return out, ErrIntegrity
		}
		for _, x := range exceptions {
			before := len(t.ov.writes[bucketRecords])
			if err := t.copyGroupException(g, x); err != nil {
				return out, err
			}
			if len(t.ov.writes[bucketRecords]) > before {
				// Metadata-only ordinary copies expire their raw bytes in a
				// bounded preparation commit. Never weaken GroupCustodySeal's
				// prohibition on unvalidated in-transaction record overrides.
				if err := authorize(t); err != nil {
					return out, err
				}
				var latest GroupRetention
				found, err := t.Get(evidenceGroupConfig, "current", &latest)
				if err != nil {
					return out, err
				}
				if !found {
					return out, ErrIntegrity
				}
				if err := latest.Validate(); err != nil {
					return out, err
				}
				if t.s.clock().Before(g.SealedAt.Add(time.Duration(max(latest.RawSeconds, rawPeriod)) * time.Second)) {
					return out, catalog.ErrGroupChanged
				}
				out.Deferred = "protected_archive_copy"
				return out, nil
			}
		}
		current, err := t.EvidenceGroup(g.ID)
		if err != nil {
			return out, err
		}
		if current == nil {
			return out, ErrIntegrity
		}
		g = current
		if err := authorize(t); err != nil {
			return out, err
		}
		finalGroup, err := t.EvidenceGroup(g.ID)
		if err != nil {
			return out, err
		}
		if finalGroup == nil {
			return out, ErrIntegrity
		}
		finalExceptions, err := t.groupExceptionsFor(finalGroup)
		if err != nil {
			return out, err
		}
		finalRaw, _ := json.Marshal(finalExceptions)
		if !bytes.Equal(finalRaw, protectedSnapshot) {
			out.Deferred = "protection_changed"
			return out, nil
		}
		if t.protectedFloor() < finalGroup.JournalThrough {
			out.Deferred = "consumer"
			return out, nil
		}
		var finalConfig GroupRetention
		if found, err := t.Get(evidenceGroupConfig, "current", &finalConfig); err != nil {
			return out, err
		} else if !found {
			return out, ErrIntegrity
		}
		if err := finalConfig.Validate(); err != nil {
			return out, err
		}
		if now.Before(finalGroup.SealedAt.Add(time.Duration(max(finalConfig.RawSeconds, rawPeriod)) * time.Second)) {
			out.Deferred = "raw_period"
			return out, nil
		}
		g = finalGroup
		if g.RawEvictedAt == nil {
			if err := t.RetireCatalogGroup(g.RawID()); err != nil {
				return out, err
			}
		}
		if err := t.clearNativeCustodyWork(g); err != nil {
			return out, err
		}
		g.RawRetiredAt = &now
		if err := t.putEvidenceGroup(g); err != nil {
			return out, err
		}
		if err := t.wakeGroupPayloads(g.ID); err != nil {
			return out, err
		}
		out.Raw = g.Count
		// Only still-native base members expire here. Detached exceptions retain
		// their own ordinary retention policy and independent payload reference.
		t.expiredRaw += int(g.Count - state.Excluded)
		for _, hook := range t.s.groupRawRetired {
			if err := hook(t, g); err != nil {
				return out, err
			}
		}
		refreshed, err := t.EvidenceGroup(g.ID)
		if err != nil {
			return out, err
		}
		if refreshed == nil {
			return out, ErrIntegrity
		}
		g = refreshed
	}
	if g.DerivedRetiredAt == nil && !now.Before(g.SealedAt.Add(time.Duration(cfg.DerivedSeconds)*time.Second)) {
		head, err := t.GroupCustodySeal(g.ID)
		if err != nil {
			return out, err
		}
		coverage, err := t.custodyCoverage(head)
		if err != nil {
			return out, err
		}
		if coverage.legacyAssignments {
			if coverage.Version == ^uint64(0) {
				return out, ErrIntegrity
			}
			coverage.Version++
			coverage.MAC = t.s.coverageStateMAC(coverage)
			if err := t.putCoverageValue(g.ID, coverageStateKey(g.ID), coverage); err != nil {
				return out, err
			}
		}
		if coverage.legacyAssignments {
			// Persist the new authenticated counter before any later _d drop.
			// Keep reaching the common event tail if raw retired in this call.
			out.Deferred = "coverage_state_upgrade"
		} else if t.pendingNativeProofWrites(g.DerivedID()) {
			out.Deferred = "coverage_preparation"
		} else if *coverage.UnfinishedAssignments > 0 {
			out.Deferred = "unfinished_claim"
		} else if t.protectedFloor() < g.JournalThrough {
			out.Deferred = "consumer"
		} else {
			for _, source := range g.Sources {
				floor, err := t.ReplayFloor(source.Identity)
				if err != nil {
					return out, err
				}
				if floor < source.Last {
					out.Deferred = "unsettled_source"
					if err := t.waitForGroupSettlement(g, source); err != nil {
						return out, err
					}
				}
			}
			if out.Deferred == "" {
				exceptions, err := t.groupExceptionsFor(g)
				if err != nil {
					return out, err
				}
				derivedOwners, _ := json.Marshal(exceptions)
				// Sparse extraction writes coverage in the still-live derived
				// slot. Commit this bounded preparation before retiring that
				// slot; a same-transaction drop would discard its proof updates.
				for _, x := range exceptions {
					for _, prepare := range t.s.groupExceptionMaterialize {
						done, err := prepare(t, x.EvidenceID)
						if err != nil {
							return out, err
						}
						if done {
							out.Deferred = "protected_archive_copy"
							return out, nil
						}
					}
				}
				recordWritesBefore := len(t.ov.writes[bucketRecords])
				rawExpiredBefore := t.expiredRaw
				for _, x := range exceptions {
					if err := t.copyGroupException(g, x); err != nil {
						return out, err
					}
				}
				if err := authorize(t); err != nil {
					return out, err
				}
				final, err := t.EvidenceGroup(g.ID)
				if err != nil {
					return out, err
				}
				if final == nil {
					return out, ErrIntegrity
				}
				owners, err := t.groupExceptionsFor(final)
				if err != nil {
					return out, err
				}
				ownersRaw, _ := json.Marshal(owners)
				preparedRecords := len(t.ov.writes[bucketRecords]) > recordWritesBefore || t.expiredRaw > rawExpiredBefore
				if !bytes.Equal(ownersRaw, derivedOwners) {
					if preparedRecords {
						return out, catalog.ErrGroupChanged
					}
					out.Deferred = "protection_changed"
					return out, nil
				}
				var latest GroupRetention
				if found, err := t.Get(evidenceGroupConfig, "current", &latest); err != nil {
					return out, err
				} else if !found {
					return out, ErrIntegrity
				}
				if err := latest.Validate(); err != nil {
					return out, err
				}
				if preparedRecords && t.s.clock().Before(final.SealedAt.Add(time.Duration(max(latest.RawSeconds, rawPeriod))*time.Second)) {
					return out, catalog.ErrGroupChanged
				}
				if t.protectedFloor() < final.JournalThrough {
					out.Deferred = "consumer"
					return out, nil
				}
				if now.Before(final.SealedAt.Add(time.Duration(max(latest.DerivedSeconds, derivedPeriod)) * time.Second)) {
					out.Deferred = "derived_period"
					return out, nil
				}
				for _, source := range final.Sources {
					floor, err := t.ReplayFloor(source.Identity)
					if err != nil {
						return out, err
					}
					if floor < source.Last {
						out.Deferred = "unsettled_source"
						return out, nil
					}
				}
				g = final
				if preparedRecords {
					// A raw hold may have been released while a metadata owner
					// remains. Commit its ordinary raw expiry before revalidating
					// the sealed base in the next bounded retirement attempt.
					out.Deferred = "protected_archive_copy"
				} else {
					// Active owners and native membership are different populations.
					// Materialized members remain ordinary records after their last
					// owner is released; their own expiry must receive the only credit.
					head, err := t.GroupCustodySeal(g.ID)
					if err != nil {
						return out, err
					}
					coverage, err := t.custodyCoverage(head)
					if err != nil {
						return out, err
					}
					if *coverage.UnfinishedAssignments != 0 {
						return out, catalog.ErrGroupChanged
					}
					if t.pendingNativeProofWrites(g.DerivedID()) {
						out.Deferred = "coverage_preparation"
					} else {
						if err := t.RetireCatalogGroup(g.DerivedID()); err != nil {
							return out, err
						}
						if err := t.clearGroupSettlementWaiters(g); err != nil {
							return out, err
						}
						g.DerivedRetiredAt = &now
						out.Derived = g.Count
						t.expiredDerived += int(g.Count - coverage.Excluded)
					}
				}
			}
		}
	}
	if out.Raw > 0 || out.Derived > 0 {
		data, _ := json.Marshal(map[string]any{"group_id": g.ID, "member_count": g.Count, "raw_retired": out.Raw > 0, "derived_retired": out.Derived > 0})
		event, err := t.AppendEvent(contract.Event{Type: contract.EventSensorGroupRetired, Target: g.Target, Subject: contract.Subject{Kind: "evidence_group", ID: g.ID}, Data: data})
		if err != nil {
			return out, err
		}
		g.LastEvent = event.Sequence
		if err := t.putEvidenceGroup(g); err != nil {
			return out, err
		}
	}
	return out, nil
}

// Coverage conversion, cancellation or an authorization callback can prepare
// proof writes in this transaction. They must commit before the physical unit
// is retired; writing the overlay afterward would correctly fail its fence.
// Ordinary retirement has no such entries and never reads member records.
func (t *Tx) pendingNativeProofWrites(group string) bool {
	for _, bucket := range []string{custodyCoverageState, custodySealState, custodyMemberPages} {
		for _, entry := range t.ov.writes[bucket] {
			if entry.group == group {
				return true
			}
		}
	}
	return false
}
