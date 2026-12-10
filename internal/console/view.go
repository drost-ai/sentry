// Package console is the operator web console: a read-only live view of one
// target built from the public API. The reader credential stays in this
// process; the browser receives only the bounded view defined here.
package console

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

const (
	windowSeconds  = 60
	trackedSeconds = 180
	maxRequests    = 40
	maxTimeline    = 12
	maxSteps       = 400
	maxRevealed    = 8192
	maxAssessments = 256
	maxDetections  = 16
	maxControls    = 16
	maxFlagged     = 4096
	maxStepKeys    = 4096
	activeIncident = 30 * time.Minute
	// The live view shows what is happening: the response of the last hour
	// and controls that are in force or ended a short while ago. Everything
	// older is on the incident and control pages.
	recentSteps   = time.Hour
	recentControl = 15 * time.Minute
	// Statistics cover the last hour, or the time since the console
	// started when that is shorter.
	statMinutes    = 60
	maxStatKeys    = 500
	topEntries     = 6
	forgetIncident = 24 * time.Hour
)

// Request outcomes shown in the live table.
const (
	OutcomeForwarded = "forwarded"
	OutcomeFlagged   = "flagged"
	OutcomeBlocked   = "blocked"
	OutcomeOther     = "other"
)

// Link states of the console's connection to the platform.
const (
	LinkConnecting = "connecting"
	LinkLive       = "live"
	LinkRetrying   = "retrying"
)

// Timeline actors.
const (
	ActorPlatform = "platform"
	ActorAgent    = "agent"
	ActorGateway  = "gateway"
	ActorOperator = "operator"
)

// Snapshot is everything the browser renders. It is bounded and contains no
// credential, grant or raw evidence other than the request lines of flagged
// requests the console was allowed to read.
type Snapshot struct {
	Target      string      `json:"target"`
	GeneratedAt time.Time   `json:"generated_at"`
	Link        Link        `json:"link"`
	KPI         KPI         `json:"kpi"`
	Buckets     []Bucket    `json:"buckets"`
	Requests    []Request   `json:"requests"`
	Detections  []Detection `json:"detections"`
	Incident    *Incident   `json:"incident,omitempty"`
	Timeline    []Step      `json:"timeline"`
	Controls    []Control   `json:"controls"`
	Stats       Stats       `json:"stats"`
}

// Stats are aggregates over the last hour of requests the console saw.
// Status, sources and routes cover the requests it read in detail.
type Stats struct {
	Minutes   []Bucket   `json:"minutes"`
	Total     int        `json:"total"`
	Forwarded int        `json:"forwarded"`
	Flagged   int        `json:"flagged"`
	Blocked   int        `json:"blocked"`
	Status    []TopEntry `json:"status"`
	Sources   []TopEntry `json:"sources"`
	Routes    []TopEntry `json:"routes"`
	Distinct  int        `json:"distinct_sources"`
}

// TopEntry is one row of a ranking: a source, a route or a status class.
type TopEntry struct {
	Name     string `json:"name"`
	Requests int    `json:"requests"`
	Flagged  int    `json:"flagged"`
	Blocked  int    `json:"blocked"`
}

// Link describes the console's own connection to the platform.
type Link struct {
	State    string    `json:"state"`
	Detail   string    `json:"detail,omitempty"`
	Since    time.Time `json:"since"`
	RawReads bool      `json:"raw_reads"`
	// Sampled is set once traffic exceeded the console's read budget: every
	// request is still counted, but only some are listed.
	Sampled bool `json:"sampled"`
}

// KPI holds the headline numbers.
type KPI struct {
	RequestsPerSecond float64 `json:"requests_per_second"`
	Total             uint64  `json:"total"`
	StoredP95MS       int64   `json:"stored_p95_ms"`
	Flagged           uint64  `json:"flagged"`
	Blocked           uint64  `json:"blocked"`
	OpenIncidents     int     `json:"open_incidents"`
	LiveControls      int     `json:"live_controls"`
}

// Bucket is one second of traffic.
type Bucket struct {
	Second    int64 `json:"second"`
	Forwarded int   `json:"forwarded"`
	Flagged   int   `json:"flagged"`
	Blocked   int   `json:"blocked"`
}

// Request is one row of the live table. Path is the raw request line target
// and is present only for flagged requests read through the audited route.
type Request struct {
	EvidenceID string    `json:"evidence_id"`
	Time       time.Time `json:"time"`
	Method     string    `json:"method"`
	Route      string    `json:"route,omitempty"`
	Path       string    `json:"path,omitempty"`
	Status     int       `json:"status"`
	Source     string    `json:"source"`
	Outcome    string    `json:"outcome"`
	Detail     string    `json:"detail,omitempty"`
	Rule       string    `json:"rule,omitempty"`
	Simulated  bool      `json:"simulated,omitempty"`
}

// Detection is one rule that fired on an incident.
type Detection struct {
	IncidentID string    `json:"incident_id"`
	Rule       string    `json:"rule"`
	Class      string    `json:"class"`
	Severity   string    `json:"severity"`
	Source     string    `json:"source"`
	Count      int       `json:"count"`
	FirstSeen  time.Time `json:"first_seen"`
}

// Incident is the banner for the most recently revised incident. State is a
// console label: "contained" means an enforcing control that cites the
// incident or covers its source is applied; the platform has no such state.
type Incident struct {
	IncidentID       string    `json:"incident_id"`
	Title            string    `json:"title"`
	Severity         string    `json:"severity"`
	Source           string    `json:"source"`
	State            string    `json:"state"`
	Revision         int       `json:"revision"`
	OpenedAt         time.Time `json:"opened_at"`
	ContainedAfterMS int64     `json:"contained_after_ms,omitempty"`
	ContainedBy      string    `json:"contained_by,omitempty"`
}

// Step is one entry of the response timeline. IncidentID and ActionID say
// what the step belongs to, when it belongs to one.
type Step struct {
	At         time.Time `json:"at"`
	Actor      string    `json:"actor"`
	Label      string    `json:"label"`
	Text       string    `json:"text"`
	IncidentID string    `json:"incident_id,omitempty"`
	ActionID   string    `json:"action_id,omitempty"`
}

// Control is one action on the target.
type Control struct {
	ActionID  string     `json:"action_id"`
	Title     string     `json:"title"`
	Scope     string     `json:"scope"`
	By        string     `json:"by"`
	Mode      string     `json:"mode"`
	State     string     `json:"state"`
	Live      bool       `json:"live"`
	Verified  bool       `json:"verified"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Blocked   uint64     `json:"blocked"`
}

type tracked struct {
	second  int64
	outcome string
	source  string
}

// minuteStat is one minute of aggregates.
type minuteStat struct {
	bucket  Bucket
	status  map[string]int
	sources map[string]*TopEntry
	routes  map[string]int
}

type latency struct {
	at time.Time
	ms int64
}

type incidentState struct {
	rev    contract.IncidentRevision
	opened time.Time
}

// State is the console's bounded in-memory view of one target. It is safe
// for concurrent use.
type State struct {
	mu     sync.Mutex
	target string
	now    func() time.Time
	link   Link
	// investigationRecords: the platform keeps agents' investigation records.
	investigationRecords bool

	buckets   map[int64]*Bucket
	minutes   map[int64]*minuteStat
	seen      map[string]*tracked
	requests  []Request
	latencies []latency
	total     uint64
	flagged   uint64
	blocked   uint64

	flaggedRule  map[string]string
	flaggedOrder []string
	rawPaths     map[string]string
	rawOrder     []string

	assessments     map[string]contract.Assessment
	assessmentOrder []string

	incidents map[string]*incidentState
	actions   map[string]contract.Action
	blockedBy map[string]uint64

	timeline  []Step
	stepKeys  map[string]bool
	stepOrder []string
}

// NewState returns an empty view of target. now may be nil (wall clock).
func NewState(target string, now func() time.Time) *State {
	if now == nil {
		now = time.Now
	}
	return &State{
		target: target, now: now,
		link:        Link{State: LinkConnecting, Since: now().UTC()},
		buckets:     map[int64]*Bucket{},
		minutes:     map[int64]*minuteStat{},
		seen:        map[string]*tracked{},
		flaggedRule: map[string]string{},
		rawPaths:    map[string]string{},
		assessments: map[string]contract.Assessment{},
		incidents:   map[string]*incidentState{},
		actions:     map[string]contract.Action{},
		blockedBy:   map[string]uint64{},
		stepKeys:    map[string]bool{},
	}
}

// SetLink records the state of the connection to the platform.
func (s *State) SetLink(state, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link.State != state {
		s.link.Since = s.now().UTC()
	}
	s.link.State, s.link.Detail = state, detail
}

// SetRawReads records whether the console's grant allows audited raw reads.
func (s *State) SetRawReads(allowed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.link.RawReads = allowed
}

func (s *State) bucket(second int64) *Bucket {
	b := s.buckets[second]
	if b == nil {
		b = &Bucket{Second: second}
		s.buckets[second] = b
	}
	return b
}

func (b *Bucket) add(outcome string, n int) {
	switch outcome {
	case OutcomeFlagged:
		b.Flagged += n
	case OutcomeBlocked:
		b.Blocked += n
	default:
		b.Forwarded += n
	}
}

// countable reports whether a journal observation is one finished client
// request: verification probes, open stages and non-HTTP records are not.
func countable(kind, stage string, probe bool) bool {
	return kind == contract.KindHTTPTransaction && !probe && stage != "open"
}

// Count records a finished request the console did not read in detail.
// It returns false for a request already known.
func (s *State) Count(evidenceID string, observedAt, durableAt time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen[evidenceID] != nil {
		return false
	}
	s.link.Sampled = true
	s.track(evidenceID, observedAt, durableAt, OutcomeForwarded, nil)
	return true
}

func (s *State) minute(second int64) *minuteStat {
	key := second / 60
	m := s.minutes[key]
	if m == nil {
		m = &minuteStat{bucket: Bucket{Second: key * 60}, status: map[string]int{}, sources: map[string]*TopEntry{}, routes: map[string]int{}}
		s.minutes[key] = m
	}
	return m
}

// statKey bounds a ranking's keys: beyond the bound everything new is
// counted together.
func statKey[V any](m map[string]V, key string) string {
	if _, known := m[key]; known || len(m) < maxStatKeys {
		return key
	}
	return "others"
}

func statusClass(status int) string {
	if status >= 200 && status < 600 {
		return string(rune('0'+status/100)) + "xx"
	}
	return "none"
}

// track counts one request. row is nil for a request the console did not
// read in detail.
func (s *State) track(evidenceID string, observedAt, durableAt time.Time, outcome string, row *Request) {
	second := observedAt.Unix()
	t := &tracked{second: second, outcome: outcome}
	s.seen[evidenceID] = t
	s.bucket(second).add(outcome, 1)
	m := s.minute(second)
	m.bucket.add(outcome, 1)
	if row != nil {
		t.source = row.Source
		m.status[statusClass(row.Status)]++
		route := row.Route
		if route == "" {
			route = "No named route"
		}
		m.routes[statKey(m.routes, route)]++
		key := statKey(m.sources, row.Source)
		src := m.sources[key]
		if src == nil {
			src = &TopEntry{Name: key}
			m.sources[key] = src
		}
		src.Requests++
		switch outcome {
		case OutcomeFlagged:
			src.Flagged++
		case OutcomeBlocked:
			src.Blocked++
		}
	}
	s.total++
	switch outcome {
	case OutcomeFlagged:
		s.flagged++
	case OutcomeBlocked:
		s.blocked++
	}
	if !durableAt.IsZero() && !durableAt.Before(observedAt) {
		s.latencies = append(s.latencies, latency{at: durableAt, ms: durableAt.Sub(observedAt).Milliseconds()})
	}
}

// Observe records one projected observation. It returns false when the
// observation is not a finished client request or is already known.
func (s *State) Observe(obs contract.Observation) bool {
	if obs.HTTP == nil || !countable(obs.Kind, obs.Stage, obs.Probe) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen[obs.EvidenceID] != nil {
		return false
	}
	h := obs.HTTP
	row := Request{EvidenceID: obs.EvidenceID, Time: obs.ObservedAt.UTC(), Method: h.Method, Route: strings.Join(h.RouteIDs, ", "), Status: h.Status, Outcome: OutcomeForwarded}
	if obs.Source != nil {
		row.Source = sourceAddress(obs.Source)
	}
	for _, m := range h.PolicyMatches {
		switch m.Effect {
		case "denied":
			s.blockedBy[m.ActionID]++
		case "would_deny":
			row.Simulated = true
		}
	}
	switch {
	case h.Disposition == contract.DispositionDenied:
		row.Outcome = OutcomeBlocked
	case s.flaggedRule[obs.EvidenceID] != "":
		row.Outcome, row.Rule = OutcomeFlagged, s.flaggedRule[obs.EvidenceID]
	case h.Disposition != "" && h.Disposition != contract.DispositionForwarded:
		row.Outcome, row.Detail = OutcomeOther, h.Disposition
	}
	if row.Rule == "" {
		row.Rule = s.flaggedRule[obs.EvidenceID]
	}
	row.Path = s.rawPaths[obs.EvidenceID]
	var durable time.Time
	if obs.Durability.LocalDurable != nil {
		durable = *obs.Durability.LocalDurable
	}
	s.track(obs.EvidenceID, obs.ObservedAt, durable, row.Outcome, &row)
	s.insert(row)
	return true
}

// insert keeps requests newest first by observation time.
func (s *State) insert(row Request) {
	i := sort.Search(len(s.requests), func(i int) bool { return !s.requests[i].Time.After(row.Time) })
	s.requests = append(s.requests, Request{})
	copy(s.requests[i+1:], s.requests[i:])
	s.requests[i] = row
	if len(s.requests) > maxRequests {
		s.requests = s.requests[:maxRequests]
	}
}

func sourceAddress(src *contract.SourceSummary) string {
	if src.ClientIP != "" {
		return src.ClientIP
	}
	if src.PeerIP != "" {
		return src.PeerIP
	}
	return sourceOfKey(src.Key)
}

// sourceOfKey turns an incident source key into what an operator reads.
func sourceOfKey(key string) string {
	kind, value, ok := strings.Cut(key, ":")
	switch {
	case !ok:
		return key
	case kind == "peer" || kind == "client":
		return value
	default:
		return kind
	}
}

var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Incident records an incident revision. It returns the evidence IDs this
// revision flags for the first time, which the caller may read raw.
func (s *State) Incident(rev contract.IncidentRevision) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.incidents[rev.IncidentID]
	if cur == nil {
		opened := rev.Timing.FirstObservedAt
		if opened.IsZero() {
			opened = s.now()
		}
		cur = &incidentState{opened: opened.UTC()}
		s.incidents[rev.IncidentID] = cur
	} else if rev.Revision < cur.rev.Revision || rev.Revision == cur.rev.Revision && rev.EnvelopeRevision < cur.rev.EnvelopeRevision {
		return nil
	}
	cur.rev = rev
	// The most severe rule names a request cited by several signals.
	signals := append([]contract.Signal(nil), rev.Signals...)
	sort.SliceStable(signals, func(i, j int) bool { return severityRank[signals[i].Severity] > severityRank[signals[j].Severity] })
	var fresh []string
	for _, sig := range signals {
		for _, id := range sig.Evidence {
			if s.flaggedRule[id] != "" {
				continue
			}
			s.flaggedRule[id] = sig.RuleID
			s.flaggedOrder = append(s.flaggedOrder, id)
			fresh = append(fresh, id)
			s.reclassify(id, sig.RuleID)
		}
	}
	for len(s.flaggedOrder) > maxFlagged {
		old := s.flaggedOrder[0]
		s.flaggedOrder = s.flaggedOrder[1:]
		delete(s.flaggedRule, old)
	}
	return fresh
}

// reclassify marks an already counted request as flagged. A blocked request
// stays blocked: the control's outcome is the more important fact.
func (s *State) reclassify(evidenceID, rule string) {
	for i := range s.requests {
		if s.requests[i].EvidenceID == evidenceID {
			s.requests[i].Rule = rule
			if s.requests[i].Outcome == OutcomeForwarded {
				s.requests[i].Outcome = OutcomeFlagged
			}
		}
	}
	t := s.seen[evidenceID]
	if t == nil || t.outcome != OutcomeForwarded {
		return
	}
	if b := s.buckets[t.second]; b != nil && b.Forwarded > 0 {
		b.Forwarded--
		b.Flagged++
	}
	if m := s.minutes[t.second/60]; m != nil && m.bucket.Forwarded > 0 {
		m.bucket.Forwarded--
		m.bucket.Flagged++
		if src := m.sources[t.source]; src != nil {
			src.Flagged++
		}
	}
	t.outcome = OutcomeFlagged
	s.flagged++
}

// RawPath records the request target of a request the console was allowed
// to read. The store is bounded: the oldest entries are forgotten.
func (s *State) RawPath(evidenceID, requestURI string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, known := s.rawPaths[evidenceID]; !known {
		s.rawOrder = append(s.rawOrder, evidenceID)
		for len(s.rawOrder) > maxRevealed {
			delete(s.rawPaths, s.rawOrder[0])
			s.rawOrder = s.rawOrder[1:]
		}
	}
	s.rawPaths[evidenceID] = requestURI
	for i := range s.requests {
		if s.requests[i].EvidenceID == evidenceID {
			s.requests[i].Path = requestURI
		}
	}
}

// Action records the current state of an action.
func (s *State) Action(a contract.Action) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actions[a.ActionID] = a
}

// Known reports whether an observation was already counted.
func (s *State) Known(evidenceID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[evidenceID] != nil
}

// AddStep appends a timeline entry once per key.
func (s *State) AddStep(key string, step Step) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stepKeys[key] {
		return
	}
	s.stepKeys[key] = true
	s.stepOrder = append(s.stepOrder, key)
	for len(s.stepOrder) > maxStepKeys {
		delete(s.stepKeys, s.stepOrder[0])
		s.stepOrder = s.stepOrder[1:]
	}
	step.At = step.At.UTC()
	i := sort.Search(len(s.timeline), func(i int) bool { return !s.timeline[i].At.After(step.At) })
	s.timeline = append(s.timeline, Step{})
	copy(s.timeline[i+1:], s.timeline[i:])
	s.timeline[i] = step
	if len(s.timeline) > maxSteps {
		s.timeline = s.timeline[:maxSteps]
	}
}

// RawReads reports whether the console may read raw evidence at all.
func (s *State) RawReads() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.link.RawReads
}

// unreadFrom returns the listed requests of a source whose request line has
// not been read.
func (s *State) unreadFrom(address string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.requests {
		if r.Source == address && r.Path == "" {
			out = append(out, r.EvidenceID)
		}
	}
	return out
}

// RawPathOf returns the request target read for a request, if any.
func (s *State) RawPathOf(evidenceID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, ok := s.rawPaths[evidenceID]
	return path, ok
}

// RuleOf returns the rule that flagged a request, if any.
func (s *State) RuleOf(evidenceID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flaggedRule[evidenceID]
}

// ActiveSource reports whether an incident with recent activity names this
// source address.
func (s *State) ActiveSource(address string) bool {
	if address == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, inc := range s.incidents {
		if sourceOfKey(inc.rev.SourceKey) == address && now.Sub(lastActivity(inc.rev)) <= activeIncident {
			return true
		}
	}
	return false
}

func lastActivity(rev contract.IncidentRevision) time.Time {
	if !rev.Timing.LastObservedAt.IsZero() {
		return rev.Timing.LastObservedAt
	}
	return rev.Timing.RevisedAt
}

// Assessment records an agent's assessment once.
func (s *State) Assessment(a contract.Assessment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, known := s.assessments[a.AssessmentID]; !known {
		s.assessmentOrder = append(s.assessmentOrder, a.AssessmentID)
		for len(s.assessmentOrder) > maxAssessments {
			delete(s.assessments, s.assessmentOrder[0])
			s.assessmentOrder = s.assessmentOrder[1:]
		}
	}
	s.assessments[a.AssessmentID] = a
}

// Assessments returns the assessments recorded for an incident, oldest first.
func (s *State) Assessments(incidentID string) []contract.Assessment {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []contract.Assessment{}
	for _, id := range s.assessmentOrder {
		if a := s.assessments[id]; a.IncidentID == incidentID {
			out = append(out, a)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].RecordedAt.Before(out[j].RecordedAt) })
	return out
}

// AllAssessments returns every assessment the console knows, oldest first.
func (s *State) AllAssessments() []contract.Assessment {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]contract.Assessment, 0, len(s.assessmentOrder))
	for _, id := range s.assessmentOrder {
		out = append(out, s.assessments[id])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].RecordedAt.Before(out[j].RecordedAt) })
	return out
}

// Actions returns the actions the console knows, most recent first.
func (s *State) Actions() []contract.Action {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]contract.Action, 0, len(s.actions))
	for _, a := range s.actions {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ActionID < out[j].ActionID
	})
	return out
}

// BlockedBy returns how many requests the console saw an action refuse.
func (s *State) BlockedBy(actionID string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.blockedBy[actionID]
}

// Steps returns the timeline entries of an incident and of the given
// actions, newest first.
func (s *State) Steps(incidentID string, actionIDs map[string]bool) []Step {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Step{}
	for _, step := range s.timeline {
		if step.IncidentID != "" && step.IncidentID == incidentID || step.ActionID != "" && actionIDs[step.ActionID] {
			out = append(out, step)
		}
	}
	return out
}

func liveState(state string) bool {
	switch state {
	case contract.StateAuthorized, contract.StateDispatched, contract.StateApplied, contract.StateVerified, contract.StateVerificationFailed, contract.StateRevoking:
		return true
	}
	return false
}

func enforcing(a contract.Action) bool {
	return a.Type == "gateway.request_deny" && a.Mode == "enforce" && (a.State == contract.StateApplied || a.State == contract.StateVerified)
}

// AgentLabel is the display name of whoever requested an action.
func AgentLabel(a contract.Action) string {
	if a.Request != nil && a.Request.AgentName != "" {
		return a.Request.AgentName
	}
	if a.Origin == "operator_restore" {
		return "operator"
	}
	return "agent"
}

func predicateOf(a contract.Action) *contract.RequestPredicate {
	if a.Request == nil {
		return nil
	}
	if a.Request.Deny != nil {
		return a.Request.Deny
	}
	if a.Request.Exemption != nil {
		return &a.Request.Exemption.Predicate
	}
	return nil
}

func describe(a contract.Action, target string) (title, scope string) {
	verb := "Deny requests"
	if a.Type == "gateway.policy_exemption" {
		verb = "Exempt requests"
	}
	p := predicateOf(a)
	if p == nil {
		return verb, "On " + target
	}
	title = verb
	if len(p.Methods) > 0 {
		title = strings.TrimSuffix(verb, " requests") + " " + strings.Join(p.Methods, ", ") + " requests"
	}
	if p.Source != nil && len(p.Source.CIDRs) > 0 {
		from := make([]string, len(p.Source.CIDRs))
		for i, c := range p.Source.CIDRs {
			from[i] = strings.TrimSuffix(c, "/32")
		}
		title += " from " + strings.Join(from, ", ")
	}
	scope = "All routes on " + target
	if p.Route != nil {
		if p.Route.RouteID != "" {
			scope = "Route " + p.Route.RouteID + " on " + target
		} else if p.Route.Path != nil {
			scope = "Path " + p.Route.Path.Value + " on " + target
		} else {
			scope = "One exact path on " + target
		}
	}
	if n := len(p.Headers) + len(p.Query); n > 0 || p.Body != nil {
		scope += ", with further conditions"
	}
	return title, scope
}

// covers reports whether an action's source clause contains addr.
func covers(a contract.Action, addr string) bool {
	p := predicateOf(a)
	if p == nil || p.Source == nil {
		return false
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	for _, c := range p.Source.CIDRs {
		if prefix, err := netip.ParsePrefix(c); err == nil && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

var incidentTitles = map[string]string{
	"http.sql_injection":            "SQL injection attempts from one source",
	"http.command_injection":        "Command injection attempts from one source",
	"http.path_traversal":           "Path traversal attempts from one source",
	"http.sensitive_file_probe":     "Probing for sensitive files",
	"http.scanner_burst":            "Scanning burst from one source",
	"http.server_output_disclosure": "Server output disclosed in a response",
}

func incidentTitle(rev contract.IncidentRevision) string {
	best, rank := "", -1
	for _, sig := range rev.Signals {
		if r := severityRank[sig.Severity]; r > rank {
			best, rank = sig.RuleID, r
		}
	}
	if t := incidentTitles[best]; t != "" {
		return t
	}
	if best != "" {
		return best
	}
	return "Incident " + rev.IncidentID
}

// Snapshot returns the current view and drops what has aged out.
func (s *State) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	nowSec := now.Unix()
	s.prune(now)

	out := Snapshot{Target: s.target, GeneratedAt: now, Link: s.link,
		Buckets: make([]Bucket, 0, windowSeconds), Requests: append([]Request{}, s.requests...),
		Detections: []Detection{}, Timeline: []Step{}, Controls: []Control{}}
	for _, step := range s.timeline {
		if len(out.Timeline) == maxTimeline || now.Sub(step.At) > recentSteps {
			break
		}
		out.Timeline = append(out.Timeline, step)
	}
	for sec := nowSec - windowSeconds + 1; sec <= nowSec; sec++ {
		if b := s.buckets[sec]; b != nil {
			out.Buckets = append(out.Buckets, *b)
		} else {
			out.Buckets = append(out.Buckets, Bucket{Second: sec})
		}
	}
	recent := 0
	for sec := nowSec - 5; sec < nowSec; sec++ {
		if b := s.buckets[sec]; b != nil {
			recent += b.Forwarded + b.Flagged + b.Blocked
		}
	}
	out.KPI = KPI{RequestsPerSecond: float64(recent) / 5, Total: s.total, Flagged: s.flagged, Blocked: s.blocked, StoredP95MS: s.p95()}

	out.Stats = s.stats(nowSec)

	// Controls, live first and then most recent.
	actions := make([]contract.Action, 0, len(s.actions))
	for _, a := range s.actions {
		actions = append(actions, a)
	}
	sort.Slice(actions, func(i, j int) bool {
		li, lj := liveState(actions[i].State), liveState(actions[j].State)
		if li != lj {
			return li
		}
		if !actions[i].CreatedAt.Equal(actions[j].CreatedAt) {
			return actions[i].CreatedAt.After(actions[j].CreatedAt)
		}
		return actions[i].ActionID < actions[j].ActionID
	})
	for _, a := range actions {
		live := liveState(a.State)
		if live {
			out.KPI.LiveControls++
		}
		ended := a.CreatedAt
		if a.EndedAt != nil {
			ended = *a.EndedAt
		}
		if len(out.Controls) == maxControls || !live && now.Sub(ended) > recentControl {
			continue
		}
		title, scope := describe(a, s.target)
		c := Control{ActionID: a.ActionID, Title: title, Scope: scope, By: AgentLabel(a), Mode: a.Mode, State: a.State, Live: live,
			Verified: a.State == contract.StateVerified, Blocked: s.blockedBy[a.ActionID]}
		if a.ExpiresAt != nil {
			t := a.ExpiresAt.UTC()
			c.ExpiresAt = &t
		}
		out.Controls = append(out.Controls, c)
	}

	// Detections and the banner come from incident revisions.
	var banner *incidentState
	for id, inc := range s.incidents {
		last := lastActivity(inc.rev)
		if now.Sub(last) > forgetIncident {
			delete(s.incidents, id)
			continue
		}
		// The platform ends an incident's source association after 30
		// minutes without activity; the console stops showing it then.
		if now.Sub(last) > activeIncident {
			continue
		}
		out.KPI.OpenIncidents++
		if banner == nil || inc.rev.Timing.RevisedAt.After(banner.rev.Timing.RevisedAt) ||
			inc.rev.Timing.RevisedAt.Equal(banner.rev.Timing.RevisedAt) && inc.rev.IncidentID < banner.rev.IncidentID {
			banner = inc
		}
		for _, sig := range inc.rev.Signals {
			out.Detections = append(out.Detections, Detection{IncidentID: inc.rev.IncidentID, Rule: sig.RuleID, Class: sig.Class, Severity: sig.Severity,
				Source: sourceOfKey(inc.rev.SourceKey), Count: sig.Count, FirstSeen: sig.FirstSeen.UTC()})
		}
	}
	sort.Slice(out.Detections, func(i, j int) bool {
		a, b := out.Detections[i], out.Detections[j]
		if ra, rb := severityRank[a.Severity], severityRank[b.Severity]; ra != rb {
			return ra > rb
		}
		if !a.FirstSeen.Equal(b.FirstSeen) {
			return a.FirstSeen.After(b.FirstSeen)
		}
		return a.IncidentID+a.Rule < b.IncidentID+b.Rule
	})
	if len(out.Detections) > maxDetections {
		out.Detections = out.Detections[:maxDetections]
	}
	if banner != nil {
		source := sourceOfKey(banner.rev.SourceKey)
		inc := &Incident{IncidentID: banner.rev.IncidentID, Title: incidentTitle(banner.rev), Severity: banner.rev.Severity, Source: source,
			State: "open", Revision: banner.rev.Revision, OpenedAt: banner.opened}
		for _, a := range actions {
			if !enforcing(a) {
				continue
			}
			cites := a.Request != nil && a.Request.Citations.IncidentID == banner.rev.IncidentID
			if !cites && !covers(a, source) {
				continue
			}
			at := a.CreatedAt
			if a.Applied != nil {
				at = a.Applied.AppliedAt
			}
			if ms := at.Sub(banner.opened).Milliseconds(); inc.State == "open" || ms < inc.ContainedAfterMS {
				inc.State, inc.ContainedBy = "contained", AgentLabel(a)
				inc.ContainedAfterMS = max(ms, 0)
			}
		}
		out.Incident = inc
	}
	return out
}

// stats aggregates the last hour.
func (s *State) stats(nowSec int64) Stats {
	out := Stats{Minutes: make([]Bucket, 0, statMinutes), Status: []TopEntry{}, Sources: []TopEntry{}, Routes: []TopEntry{}}
	status, routes, sources := map[string]int{}, map[string]int{}, map[string]*TopEntry{}
	for key := nowSec/60 - statMinutes + 1; key <= nowSec/60; key++ {
		m := s.minutes[key]
		if m == nil {
			out.Minutes = append(out.Minutes, Bucket{Second: key * 60})
			continue
		}
		out.Minutes = append(out.Minutes, m.bucket)
		out.Forwarded += m.bucket.Forwarded
		out.Flagged += m.bucket.Flagged
		out.Blocked += m.bucket.Blocked
		for class, n := range m.status {
			status[class] += n
		}
		for route, n := range m.routes {
			routes[route] += n
		}
		for name, src := range m.sources {
			sum := sources[name]
			if sum == nil {
				sum = &TopEntry{Name: name}
				sources[name] = sum
			}
			sum.Requests += src.Requests
			sum.Flagged += src.Flagged
			sum.Blocked += src.Blocked
		}
	}
	out.Total = out.Forwarded + out.Flagged + out.Blocked
	out.Distinct = len(sources)
	for class, n := range status {
		out.Status = append(out.Status, TopEntry{Name: class, Requests: n})
	}
	sort.Slice(out.Status, func(i, j int) bool { return out.Status[i].Name < out.Status[j].Name })
	for route, n := range routes {
		out.Routes = append(out.Routes, TopEntry{Name: route, Requests: n})
	}
	for _, src := range sources {
		out.Sources = append(out.Sources, *src)
	}
	rank := func(list []TopEntry) []TopEntry {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Requests != list[j].Requests {
				return list[i].Requests > list[j].Requests
			}
			return list[i].Name < list[j].Name
		})
		return list[:min(len(list), topEntries)]
	}
	out.Routes, out.Sources = rank(out.Routes), rank(out.Sources)
	return out
}

func (s *State) p95() int64 {
	if len(s.latencies) == 0 {
		return 0
	}
	ms := make([]int64, len(s.latencies))
	for i, l := range s.latencies {
		ms[i] = l.ms
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i] < ms[j] })
	return ms[(len(ms)*95+99)/100-1]
}

// prune drops counters and tracked requests older than the tracked window.
func (s *State) prune(now time.Time) {
	floor := now.Unix() - trackedSeconds
	for sec := range s.buckets {
		if sec < floor {
			delete(s.buckets, sec)
		}
	}
	for id, t := range s.seen {
		if t.second < floor {
			delete(s.seen, id)
		}
	}
	for key := range s.minutes {
		if key < now.Unix()/60-statMinutes {
			delete(s.minutes, key)
		}
	}
	cut := now.Add(-windowSeconds * time.Second)
	i := 0
	for i < len(s.latencies) && s.latencies[i].at.Before(cut) {
		i++
	}
	s.latencies = s.latencies[i:]
}
