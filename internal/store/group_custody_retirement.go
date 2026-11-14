package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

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
						return out, groupChanged()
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
						return out, groupChanged()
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
						return out, groupChanged()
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
					return out, groupChanged()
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
	// Ordinary HTTP expiry tells clients about each record: a custody
	// revision and a custody.changed event. Members of a retired HTTP group
	// get the same, appended in bounded steps after the raw data is gone
	// (the event never precedes the fact). Derived retirement waits for the
	// last of them, since they are read from the group's membership pages.
	// The members excluded as protected exceptions when the derived slot was
	// retired; the membership proof is gone with that slot afterwards.
	var httpDerivedExcluded uint64
	httpEventsPending := false
	if g.Kind == GroupKindHTTP && g.RawRetiredAt != nil && g.RawExpiryEvents < g.Count {
		if err := t.appendHTTPRawExpiryEvents(g); err != nil {
			return out, err
		}
		httpEventsPending = g.RawExpiryEvents < g.Count
		if httpEventsPending {
			if err := t.scheduleEvidenceGroup(g, now); err != nil {
				return out, err
			}
			if out.Raw == 0 {
				out.Deferred = "raw_expiry_events"
			}
		}
	}
	if !httpEventsPending && g.DerivedRetiredAt == nil && !now.Before(g.SealedAt.Add(time.Duration(cfg.DerivedSeconds)*time.Second)) {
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
						return out, groupChanged()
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
					return out, groupChanged()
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
						return out, groupChanged()
					}
					if t.pendingNativeProofWrites(g.DerivedID()) {
						out.Deferred = "coverage_preparation"
					} else {
						if g.Kind == GroupKindHTTP {
							if err := t.writeHTTPProvenance(g, now); err != nil {
								return out, err
							}
						}
						if err := t.RetireCatalogGroup(g.DerivedID()); err != nil {
							return out, err
						}
						if err := t.clearGroupSettlementWaiters(g); err != nil {
							return out, err
						}
						g.DerivedRetiredAt = &now
						out.Derived = g.Count
						t.expiredDerived += int(g.Count - coverage.Excluded)
						httpDerivedExcluded = coverage.Excluded
					}
				}
			}
		}
	}
	if g.Kind == GroupKindHTTP {
		// Ordinary HTTP expiry appends no retirement event, so an HTTP
		// group's retirement appends none either. LastEvent stays zero: it
		// only keeps a retired group's summary until the journal floor has
		// passed the event that names the group, and here no event does.
		if out.Raw > 0 || out.Derived > 0 {
			if err := t.putEvidenceGroup(g); err != nil {
				return out, err
			}
			// What ordinary retention would have counted as completed
			// deletions, one per member and phase: members still in the
			// group. Detached exceptions are counted by their own expiry.
			excluded := httpDerivedExcluded
			if out.Derived == 0 {
				h, err := t.GroupCustodySeal(g.ID)
				if err != nil {
					return out, err
				}
				state, err := t.custodyCoverage(h)
				if err != nil {
					return out, err
				}
				excluded = state.Excluded
			}
			var raw, derived uint64
			if out.Raw > 0 {
				raw = g.Count - excluded
			}
			if out.Derived > 0 {
				derived = g.Count - excluded
			}
			for _, hook := range t.s.httpGroupRetired {
				if err := hook(t, g.Target, raw, derived); err != nil {
					return out, err
				}
			}
		}
		return out, nil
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

// httpRawExpiryBatch bounds the custody.changed events one retirement step
// appends for a retired HTTP group.
const httpRawExpiryBatch = 512

// HTTPRawExpiryReason is the reason ordinary retention gives a record's
// expired custody revision; grouped members state the same.
const HTTPRawExpiryReason = "routine raw period ended"

// appendHTTPRawExpiryEvents appends the next bounded run of custody.changed
// events for the members of a raw-retired HTTP group, in ordinal order, and
// records how far it got in the group descriptor, so the work resumes after
// any interruption and no member is announced twice. Members that were
// copied out as protected exceptions are ordinary records and announce their
// own expiry later.
func (t *Tx) appendHTTPRawExpiryEvents(g *EvidenceGroup) error {
	if g.Kind != GroupKindHTTP || g.RawRetiredAt == nil || g.DerivedRetiredAt != nil || g.RawExpiryEvents >= g.Count {
		return ErrIntegrity
	}
	h, err := t.GroupCustodySeal(g.ID)
	if err != nil {
		return err
	}
	state, err := t.custodyCoverage(h)
	if err != nil {
		return err
	}
	first := g.RawExpiryEvents + 1
	last := min(g.Count, g.RawExpiryEvents+httpRawExpiryBatch)
	// The membership reader returns at most one page's worth per call.
	var members []CustodyMember
	for from := first; from <= last; from += custodySealPageSize {
		page, err := t.GroupCustodyMembers(g.ID, from, min(last, from+custodySealPageSize-1))
		if err != nil {
			return err
		}
		members = append(members, page...)
	}
	if uint64(len(members)) != last-first+1 {
		return ErrIntegrity
	}
	through := g.JournalThrough
	for _, m := range members {
		index := int((m.Ordinal - 1) / custodySealPageSize)
		offset := int((m.Ordinal - 1) % custodySealPageSize)
		cell, exists, err := t.custodyCoverageCell(h, state, index)
		if err != nil {
			return err
		}
		if !exists {
			return ErrIntegrity
		}
		if cell.Excluded.has(offset) {
			continue
		}
		revision, segment := 0, ""
		for _, a := range cell.Assignments {
			if a.Active.has(offset) && a.CommittedAt != nil {
				segment = a.Segment
				revision = 3
				if _, _, overdue := cell.overdueAt(offset); overdue {
					revision = 4
				}
			}
		}
		if revision == 0 {
			return fmt.Errorf("%w: a retired HTTP member has no committed custody", ErrIntegrity)
		}
		data, err := json.Marshal(contract.CustodyEventData{EvidenceID: m.EvidenceID, CustodyRevision: contract.CustodyRevision{Revision: revision, State: contract.ArchiveCommitted,
			Transition: contract.CustodyExpired, At: *g.RawRetiredAt, SegmentID: segment, Reason: HTTPRawExpiryReason}})
		if err != nil {
			return err
		}
		event, err := t.AppendEvent(contract.Event{Type: contract.EventCustodyChanged, Target: g.Target, Subject: contract.Subject{Kind: "observation", ID: m.EvidenceID}, Data: data})
		if err != nil {
			return err
		}
		through = max(through, event.Sequence)
	}
	g.RawExpiryEvents = last
	g.JournalThrough = through
	return t.putEvidenceGroup(g)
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
