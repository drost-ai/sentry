package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/sensor/follow"
	"github.com/drost-ai/sentry/internal/sensor/k8saudit"
	"github.com/drost-ai/sentry/internal/sensor/spool"
)

// auditProbeAgent prefixes the user agent of the audit probe request; the
// nonce that follows lets the agent recognize its own audit entry.
const auditProbeAgent = kubeUserAgentProbe + "/"

const kubeUserAgentProbe = "drost-sentry-sensor-audit-probe"

// followAudit reads the API server audit log (cluster scope): it maps each
// line, drops transport repeats of a stage, binds requests to targets by
// the object's namespace, and states malformed lines and requests that
// stopped after RequestReceived as gaps of the audit plane.
func (a *Agent) followAudit(ctx context.Context) {
	const cursorName = "apiserver-audit"
	omitted := func(stage string) bool { return slices.Contains(a.cfg.Audit.OmitStages, stage) }
	tracker := k8saudit.NewTracker(!omitted(contract.AuditStageReceived) && !omitted(contract.AuditStageComplete))
	var f *follow.Follower
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	for ctx.Err() == nil {
		if f == nil {
			var cp *follow.Checkpoint
			raw, cursorErr := a.readSourceCursor(cursorName)
			if cursorErr != nil {
				a.setAuditSource(contract.SourceUnavailable, "audit checkpoint unavailable: "+cursorErr.Error())
				sleepCtx(ctx, time.Second)
				continue
			}
			if raw != nil {
				var c follow.Checkpoint
				if json.Unmarshal(raw, &c) == nil {
					cp = &c
				}
			}
			var err error
			// Without a checkpoint the retained log is read from its start,
			// as for the kernel export: records keep the API server's stage
			// times, so earlier requests read as historic.
			f, err = a.openSource(followerOptions(a.cfg.Audit.LogFile), cp)
			if err != nil {
				if a.observation != nil {
					a.observation.coverage(contract.PlaneAudit, fileObservationState(a.cfg.Audit.LogFile, err), fileSourceFreshness)
				}
				a.setAuditSource(contract.SourceUnavailable, "audit log unreadable: "+err.Error())
				sleepCtx(ctx, time.Second)
				f = nil
				continue
			}
			a.setAuditSource(contract.SourceAvailable, "")
		}
		lines, cp, err := f.Read(512)
		if a.observation != nil {
			a.observation.coverage(contract.PlaneAudit, fileObservationState(a.cfg.Audit.LogFile, err), fileSourceFreshness)
		}
		for _, g := range f.Gaps() {
			a.noteGap(contract.PlaneAudit, g.Reason, g.At, g.At, 0, false, "audit log: "+g.Detail)
		}
		if err != nil {
			a.log.Error("audit log read failed", "error", err.Error())
		}
		if n, first, last, dropped := tracker.Missing(); n > 0 || dropped > 0 {
			if n > 0 {
				a.noteGap(contract.PlaneAudit, contract.GapAuditStageMissing, first, last, int64(n), true,
					"requests logged at RequestReceived with no later stage within "+k8saudit.StageWait.String()+" of API server time")
			}
			if dropped > 0 {
				now := a.clock()
				a.noteGap(contract.PlaneAudit, contract.GapAuditStageMissing, now, now, 0, false, "open requests beyond the tracking bound: their later stages were not checked")
			}
		}
		if len(lines) == 0 {
			sleepCtx(ctx, 100*time.Millisecond)
			continue
		}
		recs, stagesRead := a.mapAudit(lines, a.clock(), tracker)
		raw, _ := json.Marshal(cp)
		if err := a.commit(ctx, recs, spool.Changes{Cursors: map[string][]byte{cursorName: raw}}); err != nil {
			// Resume from the committed checkpoint: the lines are read
			// again, and the tracker has not observed their stages.
			f.Close()
			f = nil
			continue
		}
		for _, st := range stagesRead {
			tracker.Observe(st)
		}
	}
}

func (a *Agent) setAuditSource(state, why string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sourceState[contract.PlaneAudit], a.sourceWhy[contract.PlaneAudit] = state, why
}

// mapAudit maps a batch of audit log lines; it returns the records and the
// stages read, which the caller lets the tracker observe once they are
// committed.
func (a *Agent) mapAudit(lines []follow.Line, observed time.Time, tracker *k8saudit.Tracker) ([]*contract.SensorRecord, []*contract.AuditEvent) {
	in := make([]auditInput, len(lines))
	for i, l := range lines {
		// A line longer than the bound is not an event.
		in[i] = auditInput{data: l.Data, whole: l.Last}
	}
	return a.mapAuditInputs(in, observed, tracker, "sentry-audit", "apiserver_audit:log")
}

// auditInput is one audit event as its transport delivered it: a log line,
// or a provider log event with its delivery and availability time.
type auditInput struct {
	data      []byte
	whole     bool
	provider  *contract.ProviderDelivery
	available *time.Time
}

func (a *Agent) mapAuditInputs(in []auditInput, observed time.Time, tracker *k8saudit.Tracker, collector, hook string) ([]*contract.SensorRecord, []*contract.AuditEvent) {
	var recs []*contract.SensorRecord
	var stagesRead []*contract.AuditEvent
	inBatch := map[string]bool{}
	parseLost, repeats := int64(0), int64(0)
	var events uint64
	for _, l := range in {
		if !l.whole {
			parseLost++
			continue
		}
		ev, err := k8saudit.Parse(l.data)
		if err != nil {
			parseLost++
			continue
		}
		if a.auditProbe(ev.Audit, observed) {
			continue
		}
		if key := k8saudit.NativeID(ev.Audit); tracker.Seen(ev.Audit) || inBatch[key] {
			repeats++
			continue
		} else {
			inBatch[key] = true
			stagesRead = append(stagesRead, ev.Audit)
		}
		ev.Audit.Provider = l.provider
		for _, t := range a.auditTargets(ev) {
			occurred := ev.Audit.StageAt
			r := a.base(t, contract.SensorAudit, observed, &occurred, contract.ClockAPIServer)
			r.Source.Collector, r.Source.CollectorVersion, r.Source.Hook, r.Source.NativeID = collector, a.cfg.Audit.APIServerVersion, hook, k8saudit.NativeID(ev.Audit)
			r.Times.ProviderAvailableAt = l.available
			r.Audit = ev.Audit
			recs = append(recs, r)
			events++
		}
	}
	if parseLost > 0 {
		now := a.clock()
		a.noteGap(contract.PlaneAudit, contract.GapParserLoss, now, now, parseLost, true, "audit events that did not decode as audit.k8s.io/v1 events")
	}
	if repeats > 0 {
		a.log.Info("audit stages repeated by the transport were not recorded again", "repeats", repeats)
	}
	if events > 0 {
		a.mu.Lock()
		a.stats[contract.PlaneAudit].events += events
		if observed.After(a.stats[contract.PlaneAudit].lastEvent) {
			a.stats[contract.PlaneAudit].lastEvent = observed
		}
		a.mu.Unlock()
	}
	return recs, stagesRead
}

// auditTargets binds an audit request to the targets of its object's
// namespace (or of the namespace object itself); requests on
// cluster-scoped objects and non-resource requests go only to targets that
// ask for them.
func (a *Agent) auditTargets(ev *k8saudit.Event) []*target {
	var out []*target
	for _, t := range a.targets {
		if !t.planes[contract.PlaneAudit] {
			continue
		}
		switch {
		case ev.Namespace != "" && t.ns[ev.Namespace]:
		case ev.Namespace == "" && ev.Resource == "namespaces" && t.ns[ev.Name]:
		case ev.Namespace == "" && t.cfg.AuditClusterScoped:
		default:
			continue
		}
		out = append(out, t)
	}
	return out
}

// auditProbes induces, every probe interval, one harmless API request the
// agent may make (a get of the kube-system namespace) marked by its user
// agent; the audit plane is verified when that request's entry is read
// back from the log (auditProbe).
func (a *Agent) auditProbes(ctx context.Context) {
	tick := time.NewTicker(a.cfg.probeInterval())
	defer tick.Stop()
	for {
		var ns struct{}
		if err := a.kc.GetAs(ctx, "/api/v1/namespaces/kube-system", auditProbeAgent+a.probeNonce, &ns); err != nil && ctx.Err() == nil {
			a.log.Warn("audit probe request failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// auditProbe recognizes the agent's own probe request in the audit log;
// probe entries are never published as target records.
func (a *Agent) auditProbe(ev *contract.AuditEvent, observed time.Time) bool {
	if !strings.HasPrefix(ev.UserAgent, auditProbeAgent) {
		return false
	}
	if strings.TrimPrefix(ev.UserAgent, auditProbeAgent) == a.probeNonce && ev.Stage == contract.AuditStageComplete && ev.ResponseCode == 200 {
		a.mu.Lock()
		if observed.After(a.stats[contract.PlaneAudit].probeAt) {
			a.stats[contract.PlaneAudit].probeAt = observed
		}
		a.mu.Unlock()
	}
	// Another agent's probe (an earlier run, a second replica) is not
	// workload evidence either.
	return true
}
