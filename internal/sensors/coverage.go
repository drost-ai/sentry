// Package sensors keeps the platform's sensor coverage (E05,
// docs/e05-sensor-contract.md section 6): per target, sensor source (node)
// and plane, what the source reported in its heartbeats, the losses and
// gaps it recorded, and when its plane last delivered an event or a
// verified probe. Coverage is derived from committed evidence only; a
// running collector proves nothing without its plane statements, and a
// silent source becomes stale.
package sensors

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const bucketCoverage = "sensor_coverage" // target \0 producer \0 plane -> planeState

// maxHistory bounds a plane's coverage history.
const maxHistory = 32

// ProbeFresh is how long an end-to-end probe keeps a plane verified.
const ProbeFresh = 10 * time.Minute

type planeState struct {
	Target          string     `json:"target"`
	Producer        string     `json:"producer"`
	Cluster         string     `json:"cluster"`
	NodeUID         string     `json:"node_uid,omitempty"`
	NodeName        string     `json:"node_name,omitempty"`
	Plane           string     `json:"plane"`
	Reported        string     `json:"reported,omitempty"`
	Reason          string     `json:"reason,omitempty"`
	CounterEpoch    string     `json:"counter_epoch,omitempty"`
	LastLostTotal   uint64     `json:"last_lost_total"`
	LostKnown       int64      `json:"lost_known"`
	LossUncertain   bool       `json:"loss_uncertain"`
	Gaps            int64      `json:"gaps"`
	LastHeartbeatAt *time.Time `json:"last_heartbeat_at,omitempty"`
	LastEventAt     *time.Time `json:"last_event_at,omitempty"`
	ProbeVerifiedAt *time.Time `json:"probe_verified_at,omitempty"`
	LastLossAt      *time.Time `json:"last_loss_at,omitempty"`
	// ReceivedAt is when the platform last committed a record that
	// updated this plane (the platform's own clock).
	ReceivedAt *time.Time                  `json:"received_at,omitempty"`
	History    []contract.CoverageInterval `json:"history"`
}

func key(target, producer, plane string) string { return target + "\x00" + producer + "\x00" + plane }

func load(tx *store.Tx, target, producer, plane string) (*planeState, error) {
	var ps planeState
	found, err := tx.Get(bucketCoverage, key(target, producer, plane), &ps)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return &ps, nil
}

// Hook updates coverage in the commit transaction of a sensor record
// (store.SensorHook). It never changes the record or its projection.
func Hook(tx *store.Tx, rec *contract.SensorRecord, evidenceID string, obs *contract.SensorObservation) error {
	at := rec.Times.ObservedAt
	if slices.Contains(obs.Uncertainties, contract.UncertainSequenceGap) {
		// Records before this one are missing: which planes they served is
		// unknown, so the loss is uncertain on the planes this record
		// states.
		planes := []string{rec.Plane()}
		if rec.Heartbeat != nil {
			planes = planes[:0]
			for _, p := range rec.Heartbeat.Planes {
				planes = append(planes, p.Plane)
			}
		}
		for _, plane := range planes {
			if plane == "" {
				continue
			}
			if err := update(tx, rec, plane, at, func(ps *planeState) {
				ps.LossUncertain = true
				t := at
				ps.LastLossAt = &t
				appendHistory(ps, contract.CoverageInterval{From: at, State: contract.CoverageDegraded, Reason: "producer_sequence_gap"})
			}); err != nil {
				return err
			}
		}
	}
	switch rec.Kind {
	case contract.SensorHeartbeat:
		for _, p := range rec.Heartbeat.Planes {
			if err := applyHeartbeat(tx, rec, p, at); err != nil {
				return err
			}
		}
		return nil
	case contract.SensorGap:
		return update(tx, rec, rec.Gap.Plane, at, func(ps *planeState) {
			ps.Gaps++
			if rec.Gap.CountKnown {
				ps.LostKnown += rec.Gap.Count
			} else {
				ps.LossUncertain = true
			}
			t := rec.Gap.LastAt
			ps.LastLossAt = &t
			appendHistory(ps, contract.CoverageInterval{From: rec.Gap.FirstAt, To: &t, State: contract.CoverageDegraded, Reason: rec.Gap.Reason})
		})
	}
	plane := rec.Plane()
	if plane == "" {
		return nil
	}
	return update(tx, rec, plane, at, func(ps *planeState) {
		if ps.LastEventAt == nil || at.After(*ps.LastEventAt) {
			t := at
			ps.LastEventAt = &t
		}
	})
}

// LastReceived is when the platform last committed a record of producer
// (its own clock), zero when it never did.
func LastReceived(tx *store.Tx, target, producer string) (time.Time, error) {
	var last time.Time
	err := tx.ForEach(bucketCoverage, target+"\x00"+producer+"\x00", "", func(_ string, raw []byte) error {
		var ps planeState
		if err := json.Unmarshal(raw, &ps); err != nil {
			return err
		}
		if ps.ReceivedAt != nil && ps.ReceivedAt.After(last) {
			last = *ps.ReceivedAt
		}
		return nil
	})
	return last, err
}

func update(tx *store.Tx, rec *contract.SensorRecord, plane string, at time.Time, fn func(*planeState)) error {
	target, producer := rec.Identity.Target, rec.Identity.Producer
	ps, err := load(tx, target, producer, plane)
	if err != nil {
		return err
	}
	before := ""
	if ps == nil {
		ps = &planeState{Target: target, Producer: producer, Cluster: rec.Scope.Cluster, NodeUID: rec.Scope.NodeUID, NodeName: rec.Scope.NodeName, Plane: plane, History: []contract.CoverageInterval{}}
	} else {
		before = derive(ps, at).State
	}
	fn(ps)
	received := tx.Store().Now()
	ps.ReceivedAt = &received
	if err := tx.Put(bucketCoverage, key(target, producer, plane), ps); err != nil {
		return err
	}
	after := derive(ps, at)
	if before != after.State {
		return changed(tx, ps, before, after, at)
	}
	return nil
}

func applyHeartbeat(tx *store.Tx, rec *contract.SensorRecord, p contract.PlaneStatus, at time.Time) error {
	return update(tx, rec, p.Plane, at, func(ps *planeState) {
		hb := at
		if ps.LastHeartbeatAt != nil && ps.LastHeartbeatAt.After(hb) {
			// A late heartbeat never moves coverage backwards.
			return
		}
		prior := ps.Reported
		if last := ps.LastHeartbeatAt; last != nil && hb.Sub(*last) > contract.StaleAfter {
			// The source was silent: staleness is derived when coverage is
			// read, so the history records the silent interval here, once
			// heartbeats resume, instead of carrying the earlier state
			// across it.
			from := last.Add(contract.StaleAfter)
			appendHistory(ps, contract.CoverageInterval{From: from, State: contract.CoverageStale, Reason: "no heartbeat since " + last.UTC().Format(time.RFC3339)})
			prior = ""
		}
		ps.LastHeartbeatAt = &hb
		ps.Reported, ps.Reason = p.State, p.Reason
		if p.CounterEpoch != ps.CounterEpoch {
			// A new counter epoch (collector restart or counter reset):
			// its totals start over; the difference is never read as
			// negative loss. Whether events were lost across the restart
			// is stated by the collector's own gap record.
			ps.CounterEpoch, ps.LastLostTotal = p.CounterEpoch, p.LostTotal
			if p.LostTotal > 0 {
				ps.LostKnown += int64(p.LostTotal)
				ps.LastLossAt = &hb
			}
		} else if p.LostTotal > ps.LastLostTotal {
			ps.LostKnown += int64(p.LostTotal - ps.LastLostTotal)
			ps.LastLostTotal = p.LostTotal
			ps.LastLossAt = &hb
		}
		if !p.LossKnown {
			ps.LossUncertain = true
		}
		if p.LastEventAt != nil && (ps.LastEventAt == nil || p.LastEventAt.After(*ps.LastEventAt)) {
			t := *p.LastEventAt
			ps.LastEventAt = &t
		}
		if p.ProbeVerifiedAt != nil && (ps.ProbeVerifiedAt == nil || p.ProbeVerifiedAt.After(*ps.ProbeVerifiedAt)) {
			t := *p.ProbeVerifiedAt
			ps.ProbeVerifiedAt = &t
		}
		if prior != p.State {
			appendHistory(ps, contract.CoverageInterval{From: hb, State: reportedState(p.State), Reason: p.Reason})
		}
	})
}

func reportedState(s string) string {
	switch s {
	case contract.SourceAvailable:
		return contract.CoverageAvailable
	case contract.SourceDegraded:
		return contract.CoverageDegraded
	case contract.SourceUnsupported:
		return contract.CoverageUnsupported
	case contract.SourceDenied:
		return contract.CoverageDenied
	case contract.SourceDisabled:
		return contract.CoverageDisabled
	}
	return contract.CoverageUnavailable
}

func appendHistory(ps *planeState, iv contract.CoverageInterval) {
	if n := len(ps.History); n > 0 && ps.History[n-1].To == nil && ps.History[n-1].From.Before(iv.From) {
		end := iv.From
		ps.History[n-1].To = &end
	}
	ps.History = append(ps.History, iv)
	if len(ps.History) > maxHistory {
		ps.History = ps.History[len(ps.History)-maxHistory:]
	}
}

// derive computes a plane's coverage at now from its state.
func derive(ps *planeState, now time.Time) contract.PlaneCoverage {
	pc := contract.PlaneCoverage{Plane: ps.Plane, LastHeartbeatAt: ps.LastHeartbeatAt, LastEventAt: ps.LastEventAt, ProbeVerifiedAt: ps.ProbeVerifiedAt,
		LostKnown: ps.LostKnown, LossUncertain: ps.LossUncertain, Gaps: ps.Gaps, History: ps.History}
	switch {
	case ps.LastHeartbeatAt == nil:
		pc.State, pc.Reason = contract.CoverageNotConfigured, "no heartbeat received from this source"
	case now.Sub(*ps.LastHeartbeatAt) > contract.StaleAfter:
		pc.State, pc.Reason = contract.CoverageStale, "no heartbeat since "+ps.LastHeartbeatAt.UTC().Format(time.RFC3339)
	case ps.Reported != contract.SourceAvailable:
		pc.State, pc.Reason = reportedState(ps.Reported), ps.Reason
	case ps.LastLossAt != nil && now.Sub(*ps.LastLossAt) < contract.StaleAfter:
		pc.State, pc.Reason = contract.CoverageDegraded, "events were lost in the last heartbeat interval"
	case ps.ProbeVerifiedAt != nil && now.Sub(*ps.ProbeVerifiedAt) <= ProbeFresh:
		pc.State = contract.CoverageVerified
	default:
		pc.State, pc.Reason = contract.CoverageAvailable, "source reports available; no recent end-to-end probe"
	}
	if pc.History == nil {
		pc.History = []contract.CoverageInterval{}
	}
	return pc
}

func changed(tx *store.Tx, ps *planeState, from string, to contract.PlaneCoverage, at time.Time) error {
	if from == "" {
		from = contract.CoverageNotConfigured
	}
	data, err := json.Marshal(contract.SensorCoverageEventData{Producer: ps.Producer, NodeUID: ps.NodeUID, Plane: ps.Plane, From: from, To: to.State, Reason: to.Reason, At: at})
	if err != nil {
		return err
	}
	_, err = tx.AppendEvent(contract.Event{Type: contract.EventSensorCoverage, Target: ps.Target, Subject: contract.Subject{Kind: "coverage", ID: ps.Producer}, Data: data})
	return err
}

// Coverage returns a target's per-source, per-plane coverage at now.
// Every plane a registered source covers appears, so a configured source
// that never reported is visible as not_configured.
func Coverage(tx *store.Tx, target string, now time.Time) (contract.SensorCoverage, error) {
	out := contract.SensorCoverage{Format: contract.FormatSensorCoverage, Target: target, GeneratedAt: now, Sources: []contract.NodeCoverage{}}
	sources, err := tx.SensorSources(target)
	if err != nil {
		return out, err
	}
	for _, src := range sources {
		if src.RetiredAt != nil {
			continue
		}
		nc := contract.NodeCoverage{Cluster: src.Cluster, NodeUID: src.NodeUID, NodeName: src.NodeName, Producer: src.Producer, Planes: []contract.PlaneCoverage{}}
		for _, plane := range contract.SensorPlanes {
			if !slices.Contains(src.Planes, plane) {
				continue
			}
			ps, err := load(tx, target, src.Producer, plane)
			if err != nil {
				return out, err
			}
			if ps == nil {
				nc.Planes = append(nc.Planes, contract.PlaneCoverage{Plane: plane, State: contract.CoverageNotConfigured, Reason: "no record from this source yet", History: []contract.CoverageInterval{}})
				continue
			}
			nc.Planes = append(nc.Planes, derive(ps, now))
		}
		out.Sources = append(out.Sources, nc)
	}
	return out, nil
}

// PlaneStates returns, for a target, the derived coverage state of each
// plane on each source at now (for the Defender's scoped uncertainty).
func PlaneStates(tx *store.Tx, target string, now time.Time) (map[string][]contract.PlaneCoverage, error) {
	cov, err := Coverage(tx, target, now)
	if err != nil {
		return nil, err
	}
	out := map[string][]contract.PlaneCoverage{}
	for _, src := range cov.Sources {
		for _, p := range src.Planes {
			out[p.Plane] = append(out[p.Plane], p)
		}
	}
	return out, nil
}
