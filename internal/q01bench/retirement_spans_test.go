package q01bench

import (
	"fmt"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
	"sync"
	"time"
)

// Whole-operation observations are metadata only. Endpoint censuses remain
// diagnostics and cannot improve these measured-window completion counts.
type retirementSpans struct {
	mu       sync.Mutex
	physical []store.EvidenceGroupPhysical
	// http holds the drops of HTTP evidence groups (the grouped layout,
	// docs/e11-http-evidence-groups.md): a population of its own, never
	// added to the sensor members.
	http         []store.EvidenceGroupPhysical
	logical      []retention.ExpiryCommit
	seenPhysical map[string]bool
	seenLogical  map[uint64]bool
	failure      error
}
type retirementWindow struct {
	LogicalRaw     uint64 `json:"logical_raw_completed"`
	LogicalDerived uint64 `json:"logical_derived_completed"`
	NativeRaw      uint64 `json:"native_sensor_raw_members_dropped"`
	NativeDerived  uint64 `json:"native_sensor_derived_members_dropped"`
	CrossBoundary  uint64 `json:"excluded_cross_boundary_operations"`
	// Members of HTTP evidence groups dropped. Absent from the summary when
	// zero, as in the ordinary layout: the independent assessor compares
	// this document with the counts it recomputes, field for field.
	NativeHTTPRaw     uint64 `json:"native_http_raw_members_dropped,omitempty"`
	NativeHTTPDerived uint64 `json:"native_http_derived_members_dropped,omitempty"`
}

func (r *retirementSpans) physicalCommit(e store.EvidenceGroupPhysical) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failure != nil {
		return
	}
	isHTTP := e.Kind == store.GroupKindHTTP
	if len(r.physical)+len(r.http) >= 10000 || e.Target != testenv.Target || !contract.IsSensorKind(e.Kind) && !isHTTP || e.Group == "" || e.Members == 0 || e.Members > 100000 || e.Drops != 1 || e.StartedAt.IsZero() || e.CompletedAt.Before(e.StartedAt) {
		r.failure = fmt.Errorf("invalid or excessive native physical observation")
		return
	}
	if r.seenPhysical == nil {
		r.seenPhysical = map[string]bool{}
	}
	key := fmt.Sprintf("%s/%t", e.Group, e.Raw)
	if r.seenPhysical[key] {
		r.failure = fmt.Errorf("duplicate native physical observation")
		return
	}
	r.seenPhysical[key] = true
	if isHTTP {
		r.http = append(r.http, e)
		return
	}
	r.physical = append(r.physical, e)
}
func (r *retirementSpans) logicalCommit(e retention.ExpiryCommit) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failure != nil {
		return
	}
	if len(r.logical) >= 100000 || e.Sequence == 0 || e.Raw > 100000 || e.Derived > 100000 || e.Raw+e.Derived == 0 || e.StartedAt.IsZero() || e.CompletedAt.Before(e.StartedAt) {
		r.failure = fmt.Errorf("invalid or excessive logical retirement observation")
		return
	}
	if r.seenLogical == nil {
		r.seenLogical = map[uint64]bool{}
	}
	if r.seenLogical[e.Sequence] {
		r.failure = fmt.Errorf("duplicate logical retirement observation")
		return
	}
	r.seenLogical[e.Sequence] = true
	r.logical = append(r.logical, e)
}
func (r *retirementSpans) err() error { r.mu.Lock(); defer r.mu.Unlock(); return r.failure }
func (r *retirementSpans) window(start, plannedEnd, actualEnd time.Time) (retirementWindow, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := retirementWindow{}
	if r.failure != nil {
		return out, r.failure
	}
	if !plannedEnd.After(start) || actualEnd.Before(plannedEnd) {
		return out, fmt.Errorf("retirement observation interval is incomplete")
	}
	inside := func(a, b time.Time) bool { return !a.Before(start) && b.Before(plannedEnd) }
	for _, e := range r.logical {
		if inside(e.StartedAt, e.CompletedAt) {
			out.LogicalRaw += e.Raw
			out.LogicalDerived += e.Derived
		} else if e.CompletedAt.After(start) && e.StartedAt.Before(plannedEnd) {
			out.CrossBoundary++
		}
	}
	for _, e := range r.physical {
		if inside(e.StartedAt, e.CompletedAt) {
			if e.Raw {
				out.NativeRaw += e.Members
			} else {
				out.NativeDerived += e.Members
			}
		} else if e.CompletedAt.After(start) && e.StartedAt.Before(plannedEnd) {
			out.CrossBoundary++
		}
	}
	for _, e := range r.http {
		if inside(e.StartedAt, e.CompletedAt) {
			if e.Raw {
				out.NativeHTTPRaw += e.Members
			} else {
				out.NativeHTTPDerived += e.Members
			}
		} else if e.CompletedAt.After(start) && e.StartedAt.Before(plannedEnd) {
			out.CrossBoundary++
		}
	}
	return out, nil
}

type physicalSpanAudit struct {
	store.EvidenceGroupPhysical
	StartOffsetNanos int64 `json:"start_offset_ns"`
	EndOffsetNanos   int64 `json:"end_offset_ns"`
}
type logicalSpanAudit struct {
	retention.ExpiryCommit
	StartOffsetNanos int64 `json:"start_offset_ns"`
	EndOffsetNanos   int64 `json:"end_offset_ns"`
}

func (r *retirementSpans) audit(start, end, actualEnd time.Time) map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	physical := make([]physicalSpanAudit, 0, len(r.physical))
	logical := make([]logicalSpanAudit, 0, len(r.logical))
	for _, e := range r.physical {
		physical = append(physical, physicalSpanAudit{e, e.StartedAt.Sub(start).Nanoseconds(), e.CompletedAt.Sub(start).Nanoseconds()})
	}
	for _, e := range r.logical {
		logical = append(logical, logicalSpanAudit{e, e.StartedAt.Sub(start).Nanoseconds(), e.CompletedAt.Sub(start).Nanoseconds()})
	}
	httpDrops := make([]physicalSpanAudit, 0, len(r.http))
	for _, e := range r.http {
		httpDrops = append(httpDrops, physicalSpanAudit{e, e.StartedAt.Sub(start).Nanoseconds(), e.CompletedAt.Sub(start).Nanoseconds()})
	}
	out := map[string]any{"format": "drost.sentry.retirement-spans.v1", "window_start": start, "planned_duration_ns": end.Sub(start).Nanoseconds(), "actual_duration_ns": actualEnd.Sub(start).Nanoseconds(), "physical_limit": 10000, "logical_limit": 100000, "native_sensor_member_drops": physical, "logical_record_expiry": logical, "rule": "count only start_offset_ns>=0 and end_offset_ns<planned_duration_ns; native and logical populations stay separate"}
	if len(httpDrops) != 0 {
		// Present only in the grouped HTTP layout, so an ordinary run's
		// ledger is unchanged. The physical limit covers both lists.
		out["native_http_member_drops"] = httpDrops
	}
	if r.failure != nil {
		out["error"] = r.failure.Error()
	}
	return out
}

// capture binds the artifact, selection and error state to one immutable prefix.
// A later callback may conservatively lose measurement credit, but can never be
// counted without appearing in the exact ledger used for the assessment.
func (r *retirementSpans) capture(start, end, actualEnd time.Time) (map[string]any, retirementWindow, error) {
	r.mu.Lock()
	frozen := &retirementSpans{physical: append([]store.EvidenceGroupPhysical(nil), r.physical...), http: append([]store.EvidenceGroupPhysical(nil), r.http...), logical: append([]retention.ExpiryCommit(nil), r.logical...), failure: r.failure}
	r.mu.Unlock()
	audit := frozen.audit(start, end, actualEnd)
	selected, err := frozen.window(start, end, actualEnd)
	return audit, selected, err
}
