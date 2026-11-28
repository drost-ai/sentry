package console

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

var (
	incidentIDForm = regexp.MustCompile(`^in_[a-z2-7]{26}$`)
	actionIDForm   = regexp.MustCompile(`^ac_[a-z2-7]{26}$`)
	evidenceIDForm = regexp.MustCompile(`^ev1_[0-9a-f]{32}$`)
)

const (
	maxCachedObservations = 2048
	incidentReadReason    = "operator console: incident opened by the operator"
	evidenceReadReason    = "operator console: request opened by the operator"
	releaseReason         = "released by the operator in the console"
)

// ErrNotFound is returned for a page about something the console's
// principal cannot see or that does not exist.
var ErrNotFound = errors.New("not found")

// ErrNotEnabled is returned for an operation this console was not started
// with the credential for.
var ErrNotEnabled = errors.New("not enabled")

// Pages builds the console's on-demand pages from the public API with the
// reader credential. Admin and Operator are optional further credentials:
// Admin lists principals and grants for the access page, Operator (a
// defender with action.release_others) releases controls.
type Pages struct {
	API      *apiclient.Client
	Target   string
	State    *State
	Admin    *apiclient.Client
	Operator *apiclient.Client
	// Version is the console's build identity, shown on the health page.
	Version string

	mu           sync.Mutex
	revisions    map[string]contract.IncidentRevision
	observations map[string]contract.Observation
	obsOrder     []string
}

func pageError(err error) error {
	if apiclient.Code(err) == contract.ErrNotFound {
		return ErrNotFound
	}
	return err
}

// IncidentRow is one incident in a list and the head of its page.
type IncidentRow struct {
	IncidentID       string    `json:"incident_id"`
	Title            string    `json:"title"`
	Severity         string    `json:"severity"`
	Source           string    `json:"source"`
	State            string    `json:"state"`
	Revision         int       `json:"revision"`
	OpenedAt         time.Time `json:"opened_at"`
	LastActivityAt   time.Time `json:"last_activity_at"`
	Rules            []string  `json:"rules"`
	Requests         int       `json:"requests"`
	ContainedBy      string    `json:"contained_by,omitempty"`
	ContainedAfterMS int64     `json:"contained_after_ms,omitempty"`
}

// IncidentsPage lists the target's incidents, most recent activity first.
type IncidentsPage struct {
	Target    string        `json:"target"`
	Incidents []IncidentRow `json:"incidents"`
}

// contained finds the earliest applied enforcing deny that cites the
// incident or covers its source.
func contained(rev contract.IncidentRevision, opened time.Time, actions []contract.Action) (by string, afterMS int64, ok bool) {
	source := sourceOfKey(rev.SourceKey)
	for _, a := range actions {
		if !enforcing(a) {
			continue
		}
		cites := a.Request != nil && a.Request.Citations.IncidentID == rev.IncidentID
		if !cites && !covers(a, source) {
			continue
		}
		at := a.CreatedAt
		if a.Applied != nil {
			at = a.Applied.AppliedAt
		}
		if ms := max(at.Sub(opened).Milliseconds(), 0); !ok || ms < afterMS {
			by, afterMS, ok = AgentLabel(a), ms, true
		}
	}
	return by, afterMS, ok
}

func incidentRow(rev contract.IncidentRevision, actions []contract.Action, now time.Time) IncidentRow {
	opened := rev.Timing.FirstObservedAt
	row := IncidentRow{IncidentID: rev.IncidentID, Title: incidentTitle(rev), Severity: rev.Severity, Source: sourceOfKey(rev.SourceKey),
		State: "open", Revision: rev.Revision, OpenedAt: opened.UTC(), LastActivityAt: lastActivity(rev).UTC(), Rules: []string{}}
	for _, sig := range rev.Signals {
		row.Rules = append(row.Rules, sig.RuleID)
		row.Requests += sig.Count
	}
	if by, after, ok := contained(rev, opened, actions); ok {
		row.State, row.ContainedBy, row.ContainedAfterMS = "contained", by, after
	} else if now.Sub(lastActivity(rev)) > activeIncident {
		row.State = "quiet"
	}
	return row
}

// revision returns an incident revision, from the cache when the list says
// it has not changed.
func (p *Pages) revision(ctx context.Context, sum contract.IncidentSummary) (contract.IncidentRevision, error) {
	key := fmt.Sprintf("%s/%d/%d", sum.IncidentID, sum.CurrentRevision, sum.EnvelopeRevision)
	p.mu.Lock()
	rev, ok := p.revisions[key]
	p.mu.Unlock()
	if ok {
		return rev, nil
	}
	if err := p.API.Do(ctx, "GET", "/v1/incidents/"+sum.IncidentID, nil, &rev); err != nil {
		return rev, err
	}
	p.mu.Lock()
	if p.revisions == nil || len(p.revisions) > 512 {
		p.revisions = map[string]contract.IncidentRevision{}
	}
	p.revisions[fmt.Sprintf("%s/%d/%d", rev.IncidentID, rev.Revision, rev.EnvelopeRevision)] = rev
	p.mu.Unlock()
	return rev, nil
}

func (p *Pages) actions(ctx context.Context) ([]contract.Action, error) {
	var list contract.ActionList
	if err := p.API.Do(ctx, "GET", "/v1/actions?limit=200&target="+url.QueryEscape(p.Target), nil, &list); err != nil {
		return nil, err
	}
	for _, a := range list.Actions {
		p.State.Action(a)
	}
	sort.Slice(list.Actions, func(i, j int) bool {
		if !list.Actions[i].CreatedAt.Equal(list.Actions[j].CreatedAt) {
			return list.Actions[i].CreatedAt.After(list.Actions[j].CreatedAt)
		}
		return list.Actions[i].ActionID < list.Actions[j].ActionID
	})
	return list.Actions, nil
}

// Incidents builds the incident list.
func (p *Pages) Incidents(ctx context.Context) (IncidentsPage, error) {
	page := IncidentsPage{Target: p.Target, Incidents: []IncidentRow{}}
	var list contract.IncidentList
	if err := p.API.Do(ctx, "GET", "/v1/incidents?limit=200&target="+url.QueryEscape(p.Target), nil, &list); err != nil {
		return page, err
	}
	actions, err := p.actions(ctx)
	if err != nil {
		return page, err
	}
	now := time.Now()
	for _, sum := range list.Incidents {
		rev, err := p.revision(ctx, sum)
		if err != nil {
			if gone(err) {
				continue
			}
			return page, err
		}
		page.Incidents = append(page.Incidents, incidentRow(rev, actions, now))
	}
	sort.Slice(page.Incidents, func(i, j int) bool {
		a, b := page.Incidents[i], page.Incidents[j]
		if !a.LastActivityAt.Equal(b.LastActivityAt) {
			return a.LastActivityAt.After(b.LastActivityAt)
		}
		return a.IncidentID < b.IncidentID
	})
	return page, nil
}

// SignalView is one rule that fired on an incident.
type SignalView struct {
	Rule      string          `json:"rule"`
	Class     string          `json:"class"`
	Severity  string          `json:"severity"`
	Count     int             `json:"count"`
	FirstSeen time.Time       `json:"first_seen"`
	LastSeen  time.Time       `json:"last_seen"`
	Facts     []contract.Fact `json:"facts"`
}

// Stage is one step of an incident's response with its delay from opening.
type Stage struct {
	Label   string     `json:"label"`
	Kind    string     `json:"kind"`
	At      *time.Time `json:"at,omitempty"`
	AfterMS int64      `json:"after_ms"`
	Note    string     `json:"note"`
}

// AssessmentView is an agent's recorded assessment. It is the agent's own
// claim; the platform records it and checks only the agent's authority.
type AssessmentView struct {
	AssessmentID string    `json:"assessment_id"`
	Agent        string    `json:"agent"`
	Verdict      string    `json:"verdict"`
	Confidence   string    `json:"confidence"`
	Summary      string    `json:"summary"`
	Citations    int       `json:"citations"`
	RecordedAt   time.Time `json:"recorded_at"`
	ClaimNotice  string    `json:"claim_notice"`
}

// LifecycleView says whether the platform still holds an incident open.
type LifecycleView struct {
	State      string     `json:"state"`
	ClosedAt   *time.Time `json:"closed_at,omitempty"`
	Protection string     `json:"protection"`
}

// IncidentDetail is the page of one incident.
type IncidentDetail struct {
	Incident          IncidentRow      `json:"incident"`
	Target            string           `json:"target"`
	RuleSet           string           `json:"rule_set"`
	Archive           string           `json:"archive"`
	Lifecycle         *LifecycleView   `json:"lifecycle,omitempty"`
	Stages            []Stage          `json:"stages"`
	Signals           []SignalView     `json:"signals"`
	Evidence          []Request        `json:"evidence"`
	EvidenceTotal     int              `json:"evidence_total"`
	Uncertainties     []string         `json:"uncertainties"`
	UnavailablePlanes []string         `json:"unavailable_planes"`
	Assessments       []AssessmentView `json:"assessments"`
	Controls          []ControlView    `json:"controls"`
	Timeline          []Step           `json:"timeline"`
	RawReads          bool             `json:"raw_reads"`
	// Investigations are the agents' own records of their work, newest
	// first. InvestigationRecords is false on a platform that keeps none.
	Investigations       []InvestigationRow `json:"investigations"`
	InvestigationRecords bool               `json:"investigation_records"`
}

var uncertaintyText = map[string]string{
	"source_identity_is_direct_peer_only_nat_or_shared_addresses_possible":       "The source is the address that connected. Several people can share one address.",
	"source_identity_asserted_by_trusted_proxy_nat_or_shared_addresses_possible": "The source is the address a trusted proxy reported. Several people can share one address.",
	"source_identity_unresolved_grouped_per_connection":                          "The client address could not be established; requests are grouped by connection.",
	"no_process_flow_kernel_or_audit_evidence_in_this_profile":                   "This installation has no host sensors, so there is no process, network flow, kernel or audit evidence.",
	"consequence_inferred_from_response_content_not_proof_of_execution":          "A consequence was inferred from what the application answered. That is not proof that anything executed.",
	"rules_are_deterministic_signals_not_conclusions":                            "The rules are fixed signals, not conclusions about intent.",
	"sensor_coverage_is_scoped_per_node_and_plane":                               "Sensor evidence covers only the nodes and planes that report.",
}

func plainUncertainty(token string) string {
	if text := uncertaintyText[token]; text != "" {
		return text
	}
	text := strings.ReplaceAll(token, "_", " ")
	if text == "" {
		return text
	}
	return strings.ToUpper(text[:1]) + text[1:] + "."
}

// observation returns a request's projection, cached.
func (p *Pages) observation(ctx context.Context, evidenceID string) (contract.Observation, error) {
	p.mu.Lock()
	obs, ok := p.observations[evidenceID]
	p.mu.Unlock()
	if ok {
		return obs, nil
	}
	if err := p.API.Do(ctx, "GET", "/v1/observations/"+evidenceID, nil, &obs); err != nil {
		return obs, err
	}
	p.mu.Lock()
	if p.observations == nil {
		p.observations = map[string]contract.Observation{}
	}
	if _, known := p.observations[evidenceID]; !known {
		p.obsOrder = append(p.obsOrder, evidenceID)
		for len(p.obsOrder) > maxCachedObservations {
			delete(p.observations, p.obsOrder[0])
			p.obsOrder = p.obsOrder[1:]
		}
	}
	p.observations[evidenceID] = obs
	p.mu.Unlock()
	return obs, nil
}

// requestRow renders a projection as a table row.
func (p *Pages) requestRow(obs contract.Observation, rule string) Request {
	row := Request{EvidenceID: obs.EvidenceID, Time: obs.ObservedAt.UTC(), Outcome: OutcomeForwarded, Rule: rule}
	if obs.Source != nil {
		row.Source = sourceAddress(obs.Source)
	}
	if h := obs.HTTP; h != nil {
		row.Method, row.Route, row.Status = h.Method, strings.Join(h.RouteIDs, ", "), h.Status
		for _, m := range h.PolicyMatches {
			if m.Effect == "would_deny" {
				row.Simulated = true
			}
		}
		switch {
		case h.Disposition == contract.DispositionDenied:
			row.Outcome = OutcomeBlocked
		case rule != "":
			row.Outcome = OutcomeFlagged
		case h.Disposition != "" && h.Disposition != contract.DispositionForwarded:
			row.Outcome, row.Detail = OutcomeOther, h.Disposition
		}
	}
	row.Path, _ = p.State.RawPathOf(obs.EvidenceID)
	return row
}

// Incident builds the page of one incident. Opening it reads the request
// line of each cited request through the audited route, when allowed.
func (p *Pages) Incident(ctx context.Context, id string) (IncidentDetail, error) {
	var out IncidentDetail
	if !incidentIDForm.MatchString(id) {
		return out, ErrNotFound
	}
	var rev contract.IncidentRevision
	if err := p.API.Do(ctx, "GET", "/v1/incidents/"+id, nil, &rev); err != nil {
		return out, pageError(err)
	}
	p.State.Incident(rev)
	actions, err := p.actions(ctx)
	if err != nil {
		return out, err
	}
	opened := rev.Timing.FirstObservedAt
	source := sourceOfKey(rev.SourceKey)
	out = IncidentDetail{Incident: incidentRow(rev, actions, time.Now()), Target: rev.Target, RuleSet: rev.RuleSetVersion, Archive: rev.Archive,
		Signals: []SignalView{}, Evidence: []Request{}, EvidenceTotal: rev.EvidenceCount, Uncertainties: []string{}, UnavailablePlanes: rev.UnavailablePlane,
		Assessments: []AssessmentView{}, Controls: []ControlView{}, RawReads: p.State.RawReads()}
	if out.UnavailablePlanes == nil {
		out.UnavailablePlanes = []string{}
	}

	var life contract.IncidentLifecycle
	if err := p.API.Do(ctx, "GET", "/v1/incidents/"+id+"/lifecycle", nil, &life); err == nil {
		out.Lifecycle = &LifecycleView{State: life.State, ClosedAt: life.ClosedAt, Protection: life.Protection}
		if life.State == "closed" {
			out.Incident.State = "closed"
		}
	}

	signals := append([]contract.Signal(nil), rev.Signals...)
	sort.SliceStable(signals, func(i, j int) bool { return severityRank[signals[i].Severity] > severityRank[signals[j].Severity] })
	rules := map[string]string{}
	for _, sig := range signals {
		facts := sig.Facts
		if facts == nil {
			facts = []contract.Fact{}
		}
		out.Signals = append(out.Signals, SignalView{Rule: sig.RuleID, Class: sig.Class, Severity: sig.Severity, Count: sig.Count,
			FirstSeen: sig.FirstSeen.UTC(), LastSeen: sig.LastSeen.UTC(), Facts: facts})
		for _, evidenceID := range sig.Evidence {
			if rules[evidenceID] == "" {
				rules[evidenceID] = sig.RuleID
			}
		}
	}
	for _, token := range rev.Uncertainties {
		out.Uncertainties = append(out.Uncertainties, plainUncertainty(token))
	}

	for _, evidenceID := range rev.Evidence {
		obs, err := p.observation(ctx, evidenceID)
		if err != nil {
			if gone(err) {
				continue
			}
			return out, err
		}
		if _, read := p.State.RawPathOf(evidenceID); !read && out.RawReads {
			if requestURI, err := ReadRequestLine(ctx, p.API, evidenceID, incidentReadReason); err == nil {
				p.State.RawPath(evidenceID, requestURI)
			} else if !gone(err) {
				return out, err
			}
		}
		out.Evidence = append(out.Evidence, p.requestRow(obs, rules[evidenceID]))
	}
	sort.SliceStable(out.Evidence, func(i, j int) bool { return out.Evidence[i].Time.Before(out.Evidence[j].Time) })

	actionIDs := map[string]bool{}
	var firstAgent, applied, verified *time.Time
	earliest := func(cur *time.Time, t time.Time) *time.Time {
		if t.IsZero() || cur != nil && !t.Before(*cur) {
			return cur
		}
		t = t.UTC()
		return &t
	}
	for _, a := range actions {
		cites := a.Request != nil && a.Request.Citations.IncidentID == id
		if !cites && !(covers(a, source) && !a.CreatedAt.Before(opened)) {
			continue
		}
		actionIDs[a.ActionID] = true
		out.Controls = append(out.Controls, p.controlView(a))
		firstAgent = earliest(firstAgent, a.CreatedAt)
		if a.Mode == "enforce" && a.Applied != nil {
			applied = earliest(applied, a.Applied.AppliedAt)
		}
		if a.Mode == "enforce" && a.Verification != nil && a.Verification.State == "verified" && a.Verification.VerifiedAt != nil {
			verified = earliest(verified, *a.Verification.VerifiedAt)
		}
	}
	for _, a := range p.State.Assessments(id) {
		out.Assessments = append(out.Assessments, AssessmentView{AssessmentID: a.AssessmentID, Agent: a.AgentName, Verdict: a.Verdict, Confidence: a.Confidence,
			Summary: a.Summary, Citations: len(a.Citations), RecordedAt: a.RecordedAt.UTC(), ClaimNotice: a.ClaimNotice})
		firstAgent = earliest(firstAgent, a.RecordedAt)
	}
	out.Investigations, out.InvestigationRecords = p.investigationsOf(ctx, id), p.State.InvestigationRecords()
	for _, v := range out.Investigations {
		// An agent that began an investigation had picked the incident up.
		firstAgent = earliest(firstAgent, v.StartedAt)
	}
	out.Timeline = p.State.Steps(id, actionIDs)

	stage := func(label, kind string, at *time.Time, note, pending string) Stage {
		s := Stage{Label: label, Kind: kind, At: at, Note: pending}
		if at != nil {
			s.AfterMS, s.Note = max(at.Sub(opened).Milliseconds(), 0), note
		}
		return s
	}
	openedAt := opened.UTC()
	out.Stages = []Stage{
		stage("Detected", "detected", &openedAt, "First request of the incident", ""),
		stage("Agent picked up", "agent", firstAgent, "First investigation, assessment or request by an agent", "No agent has acted"),
		stage("Block in force", "applied", applied, "Acknowledged by the gateway", "No enforcing control applied"),
		stage("Verified", "verified", verified, "Independent probe through the gateway", "Not verified"),
	}
	return out, nil
}

// DenialView is why the platform refused an action request.
type DenialView struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ImpactView is the platform's impact preview for an action.
type ImpactView struct {
	State      string   `json:"state"`
	Considered int      `json:"considered"`
	Matched    int      `json:"matched"`
	Sources    int      `json:"sources"`
	Fraction   float64  `json:"fraction"`
	Reasons    []string `json:"reasons"`
}

// VerificationView is the result of the platform's own probes.
type VerificationView struct {
	State  string     `json:"state"`
	Method string     `json:"method"`
	Passed int        `json:"passed"`
	Probes int        `json:"probes"`
	At     *time.Time `json:"at,omitempty"`
	Note   string     `json:"note,omitempty"`
}

// ControlView is one action with what was asked, what the platform decided,
// what the gateway applied and what the platform verified kept apart.
type ControlView struct {
	ActionID        string            `json:"action_id"`
	Type            string            `json:"type"`
	Title           string            `json:"title"`
	Scope           string            `json:"scope"`
	By              string            `json:"by"`
	Owner           string            `json:"owner"`
	Mode            string            `json:"mode"`
	State           string            `json:"state"`
	Live            bool              `json:"live"`
	Verified        bool              `json:"verified"`
	CreatedAt       time.Time         `json:"created_at"`
	AuthorizedAt    *time.Time        `json:"authorized_at,omitempty"`
	AppliedAt       *time.Time        `json:"applied_at,omitempty"`
	ExpiresAt       *time.Time        `json:"expires_at,omitempty"`
	EndedAt         *time.Time        `json:"ended_at,omitempty"`
	EndReason       string            `json:"end_reason,omitempty"`
	RevokedBy       string            `json:"revoked_by,omitempty"`
	DurationSeconds int               `json:"duration_seconds,omitempty"`
	Reason          string            `json:"reason,omitempty"`
	IncidentID      string            `json:"incident_id,omitempty"`
	Citations       int               `json:"citations"`
	GrantID         string            `json:"grant_id,omitempty"`
	GrantRevision   int               `json:"grant_revision,omitempty"`
	Denial          *DenialView       `json:"denial,omitempty"`
	Impact          *ImpactView       `json:"impact,omitempty"`
	Verification    *VerificationView `json:"verification,omitempty"`
	Release         *VerificationView `json:"release_verification,omitempty"`
	Blocked         uint64            `json:"blocked"`
	CanRelease      bool              `json:"can_release"`
	ClaimNotice     string            `json:"claim_notice,omitempty"`
}

func verificationView(v *contract.Verification) *VerificationView {
	if v == nil {
		return nil
	}
	out := &VerificationView{State: v.State, Method: v.Method, Probes: len(v.Probes), At: v.VerifiedAt, Note: v.Note}
	for _, probe := range v.Probes {
		if probe.Passed {
			out.Passed++
		}
	}
	return out
}

func (p *Pages) controlView(a contract.Action) ControlView {
	title, scope := describe(a, p.Target)
	live := liveState(a.State)
	c := ControlView{ActionID: a.ActionID, Type: a.Type, Title: title, Scope: scope, By: AgentLabel(a), Owner: a.Owner, Mode: a.Mode, State: a.State,
		Live: live, Verified: a.State == contract.StateVerified, CreatedAt: a.CreatedAt.UTC(), AuthorizedAt: a.AuthorizedAt, ExpiresAt: a.ExpiresAt,
		EndedAt: a.EndedAt, EndReason: a.EndReason, RevokedBy: a.RevokedBy, GrantID: a.GrantID, GrantRevision: a.GrantRevision,
		Verification: verificationView(a.Verification), Release: verificationView(a.ReleaseVerification), Blocked: p.State.BlockedBy(a.ActionID),
		ClaimNotice: a.ClaimNotice, CanRelease: p.Operator != nil && live && a.State != contract.StateRevoking}
	if a.Applied != nil {
		at := a.Applied.AppliedAt.UTC()
		c.AppliedAt = &at
	}
	if a.Request != nil {
		c.DurationSeconds, c.Reason = a.Request.DurationSeconds, a.Request.Reason
		c.IncidentID, c.Citations = a.Request.Citations.IncidentID, len(a.Request.Citations.EvidenceIDs)
	}
	if a.Denial != nil {
		c.Denial = &DenialView{Code: string(a.Denial.Code), Message: a.Denial.Message}
	}
	if a.Impact != nil {
		reasons := a.Impact.Reasons
		if reasons == nil {
			reasons = []string{}
		}
		c.Impact = &ImpactView{State: a.Impact.State, Considered: a.Impact.Baseline.Considered, Matched: a.Impact.Baseline.Matched,
			Sources: a.Impact.Baseline.DistinctSources, Fraction: a.Impact.Baseline.MatchedFraction, Reasons: reasons}
	}
	return c
}

// ControlsPage lists the controls in force and the action history.
type ControlsPage struct {
	Target     string        `json:"target"`
	InForce    []ControlView `json:"in_force"`
	History    []ControlView `json:"history"`
	CanRelease bool          `json:"can_release"`
}

// Controls builds the controls page.
func (p *Pages) Controls(ctx context.Context) (ControlsPage, error) {
	page := ControlsPage{Target: p.Target, InForce: []ControlView{}, History: []ControlView{}, CanRelease: p.Operator != nil}
	actions, err := p.actions(ctx)
	if err != nil {
		return page, err
	}
	for _, a := range actions {
		if view := p.controlView(a); view.Live {
			page.InForce = append(page.InForce, view)
		} else {
			page.History = append(page.History, view)
		}
	}
	return page, nil
}

// LedgerEntry is one transition in an action's append-only ledger.
type LedgerEntry struct {
	Sequence int       `json:"sequence"`
	From     string    `json:"from"`
	To       string    `json:"to"`
	Actor    string    `json:"actor"`
	Reason   string    `json:"reason,omitempty"`
	At       time.Time `json:"at"`
}

// ControlDetail is one action with its ledger.
type ControlDetail struct {
	Control ControlView   `json:"control"`
	Ledger  []LedgerEntry `json:"ledger"`
}

// Control builds the page of one action.
func (p *Pages) Control(ctx context.Context, id string) (ControlDetail, error) {
	out := ControlDetail{Ledger: []LedgerEntry{}}
	if !actionIDForm.MatchString(id) {
		return out, ErrNotFound
	}
	var a contract.Action
	if err := p.API.Do(ctx, "GET", "/v1/actions/"+id, nil, &a); err != nil {
		return out, pageError(err)
	}
	p.State.Action(a)
	out.Control = p.controlView(a)
	var ledger contract.ActionEventList
	if err := p.API.Do(ctx, "GET", "/v1/actions/"+id+"/events", nil, &ledger); err != nil {
		return out, pageError(err)
	}
	for _, e := range ledger.Events {
		out.Ledger = append(out.Ledger, LedgerEntry{Sequence: e.Sequence, From: e.From, To: e.To, Actor: e.Actor, Reason: e.Reason, At: e.RecordedAt.UTC()})
	}
	return out, nil
}

// Release asks the platform to release a control, as the operator
// principal. The platform decides whether that principal may.
func (p *Pages) Release(ctx context.Context, id string) (ControlView, error) {
	if p.Operator == nil {
		return ControlView{}, ErrNotEnabled
	}
	if !actionIDForm.MatchString(id) {
		return ControlView{}, ErrNotFound
	}
	var a contract.Action
	if err := p.Operator.Do(ctx, "POST", "/v1/actions/"+id+"/revoke", contract.RevokeRequest{Reason: releaseReason}, &a); err != nil {
		return ControlView{}, pageError(err)
	}
	p.State.Action(a)
	return p.controlView(a), nil
}

// CustodyStep is one change of a record's archive state.
type CustodyStep struct {
	State      string    `json:"state"`
	Transition string    `json:"transition"`
	At         time.Time `json:"at"`
}

// CustodyView is the four custody facts of a record.
type CustodyView struct {
	Capture        string        `json:"capture"`
	CaptureReasons []string      `json:"capture_reasons"`
	Durability     string        `json:"durability"`
	LocalDurableAt *time.Time    `json:"local_durable_at,omitempty"`
	Archive        string        `json:"archive"`
	CommittedAt    *time.Time    `json:"committed_at,omitempty"`
	Availability   string        `json:"availability"`
	Sources        []string      `json:"sources"`
	History        []CustodyStep `json:"history"`
}

// PolicyMatchView is one control that matched a request.
type PolicyMatchView struct {
	ActionID string `json:"action_id"`
	Mode     string `json:"mode"`
	Effect   string `json:"effect"`
}

// EvidenceDetail is the page of one request.
type EvidenceDetail struct {
	Request         Request           `json:"request"`
	Kind            string            `json:"kind"`
	CompletedAt     time.Time         `json:"completed_at"`
	Proto           string            `json:"proto"`
	Scheme          string            `json:"scheme"`
	ALPN            string            `json:"alpn,omitempty"`
	DurationMS      int64             `json:"duration_ms"`
	ResponseOrigin  string            `json:"response_origin"`
	Disposition     string            `json:"disposition"`
	UpstreamReached bool              `json:"upstream_reached"`
	RequestBytes    int64             `json:"request_bytes"`
	ResponseBytes   int64             `json:"response_bytes"`
	SourceKey       string            `json:"source_key"`
	PeerIP          string            `json:"peer_ip"`
	Resolution      string            `json:"resolution"`
	TrustRule       string            `json:"trust_rule,omitempty"`
	Matches         []PolicyMatchView `json:"matches"`
	Completeness    string            `json:"completeness"`
	Custody         *CustodyView      `json:"custody,omitempty"`
	PathRead        bool              `json:"path_read"`
	RawReads        bool              `json:"raw_reads"`
}

// Evidence builds the page of one request from its projection and custody
// record. It reads no raw evidence.
func (p *Pages) Evidence(ctx context.Context, id string) (EvidenceDetail, error) {
	var out EvidenceDetail
	if !evidenceIDForm.MatchString(id) {
		return out, ErrNotFound
	}
	obs, err := p.observation(ctx, id)
	if err != nil {
		return out, pageError(err)
	}
	out = EvidenceDetail{Request: p.requestRow(obs, p.State.RuleOf(id)), Kind: obs.Kind, CompletedAt: obs.CompletedAt.UTC(), Matches: []PolicyMatchView{},
		Completeness: obs.Completeness.Status, RawReads: p.State.RawReads()}
	_, out.PathRead = p.State.RawPathOf(id)
	if h := obs.HTTP; h != nil {
		out.Proto, out.Scheme, out.ALPN, out.DurationMS = h.Proto, h.Scheme, h.ALPN, h.DurationMS
		out.ResponseOrigin, out.Disposition, out.UpstreamReached = h.ResponseOrigin, h.Disposition, h.UpstreamReached
		out.RequestBytes, out.ResponseBytes = h.Request.Received, h.Response.Received
		for _, m := range h.PolicyMatches {
			out.Matches = append(out.Matches, PolicyMatchView{ActionID: m.ActionID, Mode: m.Mode, Effect: m.Effect})
		}
	}
	if src := obs.Source; src != nil {
		out.SourceKey, out.PeerIP, out.Resolution, out.TrustRule = src.Key, src.PeerIP, src.Resolution, src.TrustRule
	}
	var custody contract.CustodyStatus
	if err := p.API.Do(ctx, "GET", "/v1/evidence/"+id+"/custody", nil, &custody); err == nil {
		view := &CustodyView{Capture: custody.Capture.Status, CaptureReasons: custody.Capture.Reasons, Durability: custody.Durability.State,
			LocalDurableAt: custody.Durability.LocalDurable, Archive: custody.Archive.State, CommittedAt: custody.Archive.CommittedAt,
			Availability: custody.Availability.State, Sources: custody.Availability.Sources, History: []CustodyStep{}}
		if view.CaptureReasons == nil {
			view.CaptureReasons = []string{}
		}
		if view.Sources == nil {
			view.Sources = []string{}
		}
		for _, h := range custody.History {
			view.History = append(view.History, CustodyStep{State: h.State, Transition: h.Transition, At: h.At.UTC()})
		}
		out.Custody = view
	}
	return out, nil
}

// Revealed is the raw request line of one request and the audit record of
// the read.
type Revealed struct {
	EvidenceID string `json:"evidence_id"`
	Path       string `json:"path"`
	Host       string `json:"host"`
	UserAgent  string `json:"user_agent"`
	AuditID    string `json:"audit_id"`
}

// Reveal reads one request's raw record through the audited route because
// the operator asked for it.
func (p *Pages) Reveal(ctx context.Context, id string) (Revealed, error) {
	out := Revealed{EvidenceID: id}
	if !evidenceIDForm.MatchString(id) {
		return out, ErrNotFound
	}
	if !p.State.RawReads() {
		return out, ErrNotEnabled
	}
	var raw contract.RawEvidence
	if err := p.API.Do(ctx, "POST", "/v1/evidence/"+id+"/access", contract.RawAccessRequest{Reason: evidenceReadReason}, &raw); err != nil {
		return out, pageError(err)
	}
	out.AuditID = raw.AccessAudit
	if h := raw.Record.HTTP; h != nil {
		out.Path, out.Host = h.Request.RequestURI, h.Request.Host
		for name, values := range h.Request.Headers {
			if strings.EqualFold(name, "User-Agent") && len(values) > 0 {
				out.UserAgent = values[0]
			}
		}
		p.State.RawPath(id, out.Path)
	}
	return out, nil
}

// ComponentView is the health of one platform component.
type ComponentView struct {
	Component string     `json:"component"`
	Status    string     `json:"status"`
	Detail    string     `json:"detail,omitempty"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
}

// HealthPage is the platform's health as the console's principal sees it,
// and the console's own state.
type HealthPage struct {
	Target      string          `json:"target"`
	Status      string          `json:"status"`
	ServerTime  time.Time       `json:"server_time"`
	Components  []ComponentView `json:"components"`
	Build       string          `json:"build"`
	Console     string          `json:"console"`
	Link        Link            `json:"link"`
	Overdue     int             `json:"custody_overdue"`
	Lost        int             `json:"custody_lost"`
	CustodyRead bool            `json:"custody_read"`
}

// Health builds the health page.
func (p *Pages) Health(ctx context.Context) (HealthPage, error) {
	page := HealthPage{Target: p.Target, Components: []ComponentView{}, Console: p.Version, Link: p.State.Snapshot().Link}
	var health contract.Health
	if err := p.API.Do(ctx, "GET", "/v1/health", nil, &health); err != nil {
		return page, err
	}
	page.Status, page.ServerTime = health.Status, health.ServerTime.UTC()
	for _, c := range health.Components {
		page.Components = append(page.Components, ComponentView{Component: c.Component, Status: c.Status, Detail: c.Detail, LastSeen: c.LastSeen})
	}
	if caps, err := p.API.Capabilities(ctx); err == nil {
		page.Build = caps.Build
	}
	count := func(state string) (int, bool) {
		var out contract.CustodyPage
		if err := p.API.Do(ctx, "GET", "/v1/custody?state="+state+"&target="+url.QueryEscape(p.Target), nil, &out); err != nil {
			return 0, false
		}
		return len(out.Records), true
	}
	var okOverdue, okLost bool
	page.Overdue, okOverdue = count("overdue")
	page.Lost, okLost = count("confirmed_lost")
	page.CustodyRead = okOverdue && okLost
	return page, nil
}

// GrantView is a standing grant in words an operator checks.
type GrantView struct {
	GrantID       string     `json:"grant_id"`
	Revision      int        `json:"revision"`
	Status        string     `json:"status"`
	Principal     string     `json:"principal"`
	PrincipalName string     `json:"principal_name,omitempty"`
	Targets       []string   `json:"targets"`
	Capabilities  []string   `json:"capabilities"`
	Modes         []string   `json:"modes"`
	MaxDurationS  int        `json:"max_duration_seconds"`
	MaxConcurrent int        `json:"max_concurrent_actions"`
	MaxPerHour    int        `json:"max_actions_per_hour"`
	MaxImpact     float64    `json:"max_impact_fraction"`
	ValidUntil    *time.Time `json:"valid_until,omitempty"`
	IssuedAt      time.Time  `json:"issued_at"`
	Note          string     `json:"note,omitempty"`
}

// PrincipalView is a machine principal without any token material.
type PrincipalView struct {
	PrincipalID string    `json:"principal_id"`
	Name        string    `json:"name"`
	Role        string    `json:"role"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

// AgentView is an agent as its actions and assessments show it.
type AgentView struct {
	Name        string    `json:"name"`
	Principal   string    `json:"principal"`
	GrantID     string    `json:"grant_id,omitempty"`
	Actions     int       `json:"actions"`
	Refused     int       `json:"refused"`
	InForce     int       `json:"in_force"`
	Assessments int       `json:"assessments"`
	LastSeen    time.Time `json:"last_seen"`
}

// AccessPage says who the console is, which agents have acted and, when an
// administrator credential was given, every principal and grant.
type AccessPage struct {
	Target     string          `json:"target"`
	Console    PrincipalView   `json:"console"`
	Own        []GrantView     `json:"own_grants"`
	Agents     []AgentView     `json:"agents"`
	AdminRead  bool            `json:"admin_read"`
	Principals []PrincipalView `json:"principals"`
	Grants     []GrantView     `json:"grants"`
	CanRelease bool            `json:"can_release"`
}

func grantView(g contract.Grant, names map[string]string) GrantView {
	view := GrantView{GrantID: g.GrantID, Revision: g.Revision, Status: g.Status, Principal: g.Principal, PrincipalName: names[g.Principal],
		Targets: g.Targets, Capabilities: g.Capabilities, Modes: g.Modes, MaxDurationS: g.Constraints.MaxDurationSeconds,
		MaxConcurrent: g.Constraints.MaxConcurrentActions, MaxPerHour: g.Constraints.MaxActionsPerHour, MaxImpact: g.Constraints.MaxImpactFraction,
		ValidUntil: g.ValidUntil, IssuedAt: g.IssuedAt.UTC(), Note: g.Note}
	if view.Targets == nil {
		view.Targets = []string{}
	}
	if view.Capabilities == nil {
		view.Capabilities = []string{}
	}
	if view.Modes == nil {
		view.Modes = []string{}
	}
	return view
}

func principalView(pr contract.Principal) PrincipalView {
	return PrincipalView{PrincipalID: pr.PrincipalID, Name: pr.Name, Role: pr.Role, Status: pr.Status, CreatedAt: pr.CreatedAt.UTC()}
}

// Access builds the access page.
func (p *Pages) Access(ctx context.Context) (AccessPage, error) {
	page := AccessPage{Target: p.Target, Own: []GrantView{}, Agents: []AgentView{}, Principals: []PrincipalView{}, Grants: []GrantView{},
		AdminRead: p.Admin != nil, CanRelease: p.Operator != nil}
	var who contract.Whoami
	if err := p.API.Do(ctx, "GET", "/v1/whoami", nil, &who); err != nil {
		return page, err
	}
	page.Console = principalView(who.Principal)
	names := map[string]string{who.Principal.PrincipalID: who.Principal.Name}
	if p.Admin != nil {
		var principals contract.PrincipalList
		if err := p.Admin.Do(ctx, "GET", "/v1/admin/principals", nil, &principals); err != nil {
			return page, err
		}
		for _, pr := range principals.Principals {
			names[pr.PrincipalID] = pr.Name
			if pr.Target == "" || pr.Target == p.Target {
				page.Principals = append(page.Principals, principalView(pr))
			}
		}
		var grants contract.GrantList
		if err := p.Admin.Do(ctx, "GET", "/v1/admin/grants", nil, &grants); err != nil {
			return page, err
		}
		for _, g := range grants.Grants {
			if g.Status == "active" && g.CoversTarget(p.Target) {
				page.Grants = append(page.Grants, grantView(g, names))
			}
		}
		sort.Slice(page.Grants, func(i, j int) bool {
			return page.Grants[i].PrincipalName+page.Grants[i].GrantID < page.Grants[j].PrincipalName+page.Grants[j].GrantID
		})
		sort.Slice(page.Principals, func(i, j int) bool { return page.Principals[i].Name < page.Principals[j].Name })
	}
	for _, g := range who.Grants {
		if g.Status == "active" {
			page.Own = append(page.Own, grantView(g, names))
		}
	}

	actions, err := p.actions(ctx)
	if err != nil {
		return page, err
	}
	agents := map[string]*AgentView{}
	agent := func(principal, name string, at time.Time) *AgentView {
		a := agents[principal]
		if a == nil {
			a = &AgentView{Principal: principal, Name: names[principal]}
			agents[principal] = a
		}
		if a.Name == "" {
			a.Name = name
		}
		if at.After(a.LastSeen) {
			a.LastSeen = at.UTC()
		}
		return a
	}
	for _, act := range actions {
		a := agent(act.Owner, AgentLabel(act), act.CreatedAt)
		a.Actions++
		a.GrantID = act.GrantID
		if act.State == contract.StateDenied {
			a.Refused++
		}
		if liveState(act.State) {
			a.InForce++
		}
	}
	for _, as := range p.State.AllAssessments() {
		agent(as.Principal, as.AgentName, as.RecordedAt).Assessments++
	}
	for _, a := range agents {
		page.Agents = append(page.Agents, *a)
	}
	sort.Slice(page.Agents, func(i, j int) bool {
		return page.Agents[i].Name+page.Agents[i].Principal < page.Agents[j].Name+page.Agents[j].Principal
	})
	return page, nil
}
