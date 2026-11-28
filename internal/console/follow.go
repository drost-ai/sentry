package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

// followedEvents are the journal event types the console reads live.
var followedEvents = strings.Join([]string{
	contract.EventObservationRecorded, contract.EventIncidentRevised, contract.EventEscalationRaised,
	contract.EventAssessmentRecorded, contract.EventActionTransitioned,
}, ",")

// historyEvents are replayed on start so that the response timeline and the
// assessments, which the API cannot list, survive a restart of the console.
var historyEvents = strings.Join([]string{
	contract.EventEscalationRaised, contract.EventAssessmentRecorded, contract.EventActionTransitioned,
}, ",")

// Reveal modes: which requests the console reads the raw request line of.
// Every such read goes through the audited route.
const (
	RevealNone     = "none"     // never
	RevealFlagged  = "flagged"  // requests an active incident cites
	RevealIncident = "incident" // also every request from a source with an active incident
	RevealAll      = "all"      // every request read in detail
)

const (
	defaultReadBudget = 200
	defaultRawBudget  = 50
	defaultWait       = 25 * time.Second
	backfillPages     = 5
	// historyCalls bounds the replay: each call scans at most 5,000 journal
	// events on the platform, so a larger journal is replayed only in part.
	historyCalls  = 200
	rawReadReason = "operator console: request line shown to the operator"
)

// ValidReveal reports whether mode is a reveal mode.
func ValidReveal(mode string) bool {
	switch mode {
	case RevealNone, RevealFlagged, RevealIncident, RevealAll:
		return true
	}
	return false
}

// Follower keeps a State current from the public API. It only reads: every
// call is one a reader principal may make, and raw evidence is read through
// the audited route only as the reveal mode allows.
type Follower struct {
	API    *apiclient.Client
	Target string
	State  *State
	// Logf receives operational messages. It must never be given a token;
	// the follower does not hold one.
	Logf func(format string, args ...any)
	// ReadBudget bounds the observations read in detail per second. Requests
	// beyond it are counted but not listed. Zero means the default.
	ReadBudget int
	// Reveal is the reveal mode; empty means RevealIncident. It takes effect
	// only when the console's grant has evidence.raw_read.
	Reveal string
	// Wait is the long-poll duration. Zero means the default.
	Wait time.Duration

	rawReads     bool
	liveTypes    string // the event types this session follows
	pastTypes    string // and replays on start
	budgetSecond int64
	budgetUsed   int
	rawSecond    int64
	rawUsed      int
	live         bool
}

func (f *Follower) logf(format string, args ...any) {
	if f.Logf != nil {
		f.Logf(format, args...)
	}
}

func (f *Follower) reveal() string {
	if f.Reveal == "" {
		return RevealIncident
	}
	return f.Reveal
}

// Run follows the journal until ctx ends, reconnecting with backoff.
func (f *Follower) Run(ctx context.Context) error {
	backoff := time.Second
	for {
		f.live = false
		err := f.session(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		f.State.SetLink(LinkRetrying, linkDetail(err))
		f.logf("console: platform link lost: %v", err)
		if f.live {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 16*time.Second {
			backoff *= 2
		}
	}
}

// linkDetail is what the browser may be told about a failed link: the API's
// error code, never a message, address or path.
func linkDetail(err error) string {
	if code := apiclient.Code(err); code != "" {
		return string(code)
	}
	return "platform_unreachable"
}

func (f *Follower) session(ctx context.Context) error {
	caps, err := f.API.Capabilities(ctx)
	if err != nil {
		return err
	}
	f.rawReads = false
	if caps.Caller != nil {
		for i := range caps.Caller.Grants {
			g := &caps.Caller.Grants[i]
			if g.Status == "active" && g.CoversTarget(f.Target) && g.Has(contract.CapRawRead) {
				f.rawReads = true
			}
		}
	}
	f.rawReads = f.rawReads && f.reveal() != RevealNone
	f.State.SetRawReads(f.rawReads)
	// The investigation event is opt-in, and a platform older than
	// investigation records refuses a read that names it.
	f.liveTypes, f.pastTypes = followedEvents, historyEvents
	f.State.SetInvestigationRecords(keepsInvestigationRecords(caps))
	if f.State.InvestigationRecords() {
		f.liveTypes += "," + contract.EventInvestigationRecorded
		f.pastTypes += "," + contract.EventInvestigationRecorded
	}

	// History first, then the head, then the backfill: nothing between the
	// head and the backfill is missed, and what both return is ingested once.
	cursor, err := f.history(ctx, caps.Installation)
	if err != nil {
		return fmt.Errorf("replay history: %w", err)
	}
	if cursor, err = f.seekHead(ctx, cursor); err != nil {
		return fmt.Errorf("seek journal head: %w", err)
	}
	if err := f.backfill(ctx); err != nil {
		return fmt.Errorf("backfill: %w", err)
	}
	f.live = true
	f.State.SetLink(LinkLive, "")

	wait := f.Wait
	if wait <= 0 {
		wait = defaultWait
	}
	for {
		page, err := f.events(ctx, cursor, contract.MaxEventBatch, wait, f.liveTypes)
		if err != nil {
			return err
		}
		for i := range page.Events {
			if err := f.handle(ctx, &page.Events[i]); err != nil {
				return err
			}
		}
		cursor = page.NextCursor
	}
}

func (f *Follower) events(ctx context.Context, cursor string, limit int, wait time.Duration, types string) (contract.EventPage, error) {
	q := url.Values{}
	q.Set("cursor", cursor)
	q.Set("limit", strconv.Itoa(limit))
	q.Set("target", f.Target)
	q.Set("types", types)
	if wait > 0 {
		q.Set("wait", strconv.Itoa(int(wait/time.Second)))
	}
	var page contract.EventPage
	err := f.API.Do(ctx, "GET", "/v1/events?"+q.Encode(), nil, &page)
	return page, err
}

// first reads from the beginning of the retained journal. An empty cursor is
// below the floor of a pruned journal; only then is a cursor built at the
// floor, the one position the API reports without issuing a cursor for it.
func (f *Follower) first(ctx context.Context, installation string, limit int, types string) (contract.EventPage, error) {
	page, err := f.events(ctx, "", limit, 0, types)
	if apiclient.Code(err) != contract.ErrCursorExpired {
		return page, err
	}
	var apiErr *apiclient.Error
	errors.As(err, &apiErr)
	floor, perr := strconv.ParseUint(apiErr.Body.Details["floor_sequence"], 10, 64)
	if perr != nil {
		return page, err
	}
	return f.events(ctx, contract.Cursor{Installation: installation, Sequence: floor}.Encode(), limit, 0, types)
}

// history replays escalations, assessments and action transitions from the
// retained journal and returns the cursor it reached. It stops early on a
// very large journal; the console then simply knows less of the past.
func (f *Follower) history(ctx context.Context, installation string) (string, error) {
	page, err := f.first(ctx, installation, contract.MaxEventBatch, f.pastTypes)
	for calls := 1; ; calls++ {
		if err != nil {
			return "", err
		}
		for i := range page.Events {
			if err := f.handle(ctx, &page.Events[i]); err != nil {
				return "", err
			}
		}
		if len(page.Events) == 0 && page.NextCursor == "" {
			return "", nil
		}
		if calls >= historyCalls {
			f.logf("console: journal is large; history replay stopped after %d reads", calls)
			return page.NextCursor, nil
		}
		previous := page.NextCursor
		if page, err = f.events(ctx, previous, contract.MaxEventBatch, 0, f.pastTypes); err == nil && len(page.Events) == 0 && page.NextCursor == previous {
			return previous, nil
		}
	}
}

// seekHead returns a cursor at the end of the journal. The API has no "start
// from now": the console pages forward with a filter that matches almost
// nothing, which costs one bounded scan per call.
func (f *Follower) seekHead(ctx context.Context, cursor string) (string, error) {
	for {
		page, err := f.events(ctx, cursor, 1, 0, contract.EventPlatformRestored)
		if err != nil {
			return "", err
		}
		if page.NextCursor == cursor {
			return cursor, nil
		}
		cursor = page.NextCursor
	}
}

// backfill loads the last minute of traffic and the target's current
// incidents and actions.
func (f *Follower) backfill(ctx context.Context) error {
	var incidents contract.IncidentList
	if err := f.API.Do(ctx, "GET", "/v1/incidents?limit=50&target="+url.QueryEscape(f.Target), nil, &incidents); err != nil {
		return err
	}
	for _, inc := range incidents.Incidents {
		if err := f.incident(ctx, inc.IncidentID); err != nil {
			return err
		}
	}
	var actions contract.ActionList
	if err := f.API.Do(ctx, "GET", "/v1/actions?limit=200&target="+url.QueryEscape(f.Target), nil, &actions); err != nil {
		return err
	}
	for _, a := range actions.Actions {
		f.State.Action(a)
	}
	since := time.Now().Add(-windowSeconds * time.Second).UTC()
	query := contract.ObservationQuery{Target: f.Target, Since: &since, Kinds: []string{contract.KindHTTPTransaction}, Limit: contract.MaxQueryLimit}
	for page := 0; page < backfillPages; page++ {
		var out contract.ObservationPage
		if err := f.API.Do(ctx, "POST", "/v1/observations/query", query, &out); err != nil {
			return err
		}
		for _, obs := range out.Observations {
			if f.State.Observe(obs) {
				if err := f.revealRequest(ctx, obs); err != nil {
					return err
				}
			}
		}
		if out.Next == "" {
			break
		}
		query.After = out.Next
	}
	return nil
}

func (f *Follower) handle(ctx context.Context, ev *contract.Event) error {
	switch ev.Type {
	case contract.EventObservationRecorded:
		var data contract.ObservationEventData
		if err := json.Unmarshal(ev.Data, &data); err != nil {
			return nil
		}
		if !countable(data.Kind, data.Stage, data.Probe) || f.State.Known(data.EvidenceID) {
			return nil
		}
		if !f.spend() {
			f.State.Count(data.EvidenceID, data.ObservedAt, data.LocalDurableAt)
			return nil
		}
		var obs contract.Observation
		if err := f.API.Do(ctx, "GET", "/v1/observations/"+data.EvidenceID, nil, &obs); err != nil {
			if gone(err) {
				f.State.Count(data.EvidenceID, data.ObservedAt, data.LocalDurableAt)
				return nil
			}
			return err
		}
		if obs.Durability.LocalDurable == nil {
			obs.Durability.LocalDurable = &data.LocalDurableAt
		}
		if f.State.Observe(obs) {
			return f.revealRequest(ctx, obs)
		}
	case contract.EventIncidentRevised:
		return f.incident(ctx, ev.Subject.ID)
	case contract.EventEscalationRaised:
		var data contract.EscalationEventData
		if err := json.Unmarshal(ev.Data, &data); err != nil {
			return nil
		}
		f.State.AddStep(ev.EventID, Step{At: data.EscalatedAt, Actor: ActorPlatform, Label: "Platform", Text: escalationText(data), IncidentID: data.IncidentID})
	case contract.EventAssessmentRecorded:
		var a contract.Assessment
		if err := f.API.Do(ctx, "GET", "/v1/assessments/"+ev.Subject.ID, nil, &a); err != nil {
			if gone(err) {
				return nil
			}
			return err
		}
		f.State.Assessment(a)
		label := a.AgentName
		if label == "" {
			label = "agent"
		}
		f.State.AddStep(ev.EventID, Step{At: a.RecordedAt, Actor: ActorAgent, Label: label, IncidentID: a.IncidentID,
			Text: fmt.Sprintf("Recorded an assessment (%s, %s confidence) citing %d evidence records.", a.Verdict, a.Confidence, len(a.Citations))})
	case contract.EventInvestigationRecorded:
		var v contract.Investigation
		if err := f.API.Do(ctx, "GET", "/v1/investigations/"+ev.Subject.ID, nil, &v); err != nil {
			if gone(err) {
				return nil
			}
			return err
		}
		label := v.AgentName
		if label == "" {
			label = "agent"
		}
		ended := map[string]string{contract.InvestigationAssessed: "ended in an assessment", contract.InvestigationNoAssessment: "ended without an assessment", contract.InvestigationFailed: "failed"}[v.Outcome]
		f.State.AddStep(ev.EventID, Step{At: v.RecordedAt, Actor: ActorAgent, Label: label, IncidentID: v.IncidentID,
			Text: fmt.Sprintf("Recorded its investigation: %d model calls, %d tool calls, %s.", v.ModelCalls, v.ToolCalls, ended)})
	case contract.EventActionTransitioned:
		var data contract.ActionEventData
		if err := json.Unmarshal(ev.Data, &data); err != nil {
			return nil
		}
		var a contract.Action
		if err := f.API.Do(ctx, "GET", "/v1/actions/"+data.ActionID, nil, &a); err != nil {
			if gone(err) {
				return nil
			}
			return err
		}
		f.State.Action(a)
		if step, ok := transitionStep(a, data, ev.RecordedAt); ok {
			f.State.AddStep(ev.EventID, step)
		}
	}
	return nil
}

// gone reports an API answer that will not change on retry for this record.
func gone(err error) bool {
	var apiErr *apiclient.Error
	return errors.As(err, &apiErr) && apiErr.Status >= 400 && apiErr.Status < 500 && apiErr.Status != 401 && apiErr.Status != 429
}

func spend(second *int64, used *int, budget int) bool {
	if now := time.Now().Unix(); now != *second {
		*second, *used = now, 0
	}
	if *used >= budget {
		return false
	}
	*used++
	return true
}

// spend takes one detailed read from this second's budget.
func (f *Follower) spend() bool {
	budget := f.ReadBudget
	if budget <= 0 {
		budget = defaultReadBudget
	}
	return spend(&f.budgetSecond, &f.budgetUsed, budget)
}

// revealRequest reads the request line of a newly listed request when the
// reveal mode asks for it: always in RevealAll, and in RevealIncident when
// its source has an active incident.
func (f *Follower) revealRequest(ctx context.Context, obs contract.Observation) error {
	if !f.rawReads || obs.Source == nil {
		return nil
	}
	switch f.reveal() {
	case RevealAll:
	case RevealIncident:
		if !f.State.ActiveSource(sourceAddress(obs.Source)) {
			return nil
		}
	default:
		return nil
	}
	return f.readRaw(ctx, obs.EvidenceID)
}

// readRaw reads one request line through the audited route, within the raw
// read budget. A request already read is not read again.
func (f *Follower) readRaw(ctx context.Context, evidenceID string) error {
	if _, known := f.State.RawPathOf(evidenceID); known {
		return nil
	}
	if !spend(&f.rawSecond, &f.rawUsed, defaultRawBudget) {
		return nil
	}
	requestURI, err := ReadRequestLine(ctx, f.API, evidenceID, rawReadReason)
	if err != nil {
		if gone(err) {
			return nil
		}
		return err
	}
	f.State.RawPath(evidenceID, requestURI)
	return nil
}

// ReadRequestLine reads a request's target through the audited raw evidence
// route. The platform records the read under the caller's principal.
func ReadRequestLine(ctx context.Context, api *apiclient.Client, evidenceID, reason string) (string, error) {
	var raw contract.RawEvidence
	if err := api.Do(ctx, "POST", "/v1/evidence/"+evidenceID+"/access", contract.RawAccessRequest{Reason: reason}, &raw); err != nil {
		return "", err
	}
	if raw.Record.HTTP == nil {
		return "", nil
	}
	return raw.Record.HTTP.Request.RequestURI, nil
}

func (f *Follower) incident(ctx context.Context, id string) error {
	var rev contract.IncidentRevision
	if err := f.API.Do(ctx, "GET", "/v1/incidents/"+id, nil, &rev); err != nil {
		if gone(err) {
			return nil
		}
		return err
	}
	fresh := f.State.Incident(rev)
	// Every raw read is audited. Only an incident that is still active is
	// shown, so only its requests are worth reading; a restart must not
	// re-read the evidence of every incident the target ever had.
	if !f.rawReads || time.Since(lastActivity(rev)) > activeIncident {
		return nil
	}
	if f.reveal() == RevealIncident || f.reveal() == RevealAll {
		// Requests of this source that were listed before the incident
		// existed are part of the same story.
		fresh = append(fresh, f.State.unreadFrom(sourceOfKey(rev.SourceKey))...)
	}
	for _, evidenceID := range fresh {
		if err := f.readRaw(ctx, evidenceID); err != nil {
			return err
		}
	}
	return nil
}

func escalationText(d contract.EscalationEventData) string {
	switch d.Reason {
	case "new_incident":
		return "Incident opened (" + d.Severity + " severity) and escalated to agents."
	case "severity_increase":
		return "Incident severity rose to " + d.Severity + "."
	case "new_rule":
		return "A further rule fired on the incident."
	case "new_consequence":
		return "A consequence was detected on the incident."
	}
	return "Incident escalated."
}

// transitionStep words one action transition for the timeline.
func transitionStep(a contract.Action, d contract.ActionEventData, at time.Time) (Step, bool) {
	title, _ := describe(a, a.Target)
	agent := AgentLabel(a)
	step := Step{At: at, ActionID: a.ActionID}
	if a.Request != nil {
		step.IncidentID = a.Request.Citations.IncidentID
	}
	switch d.To {
	case contract.StateRequested:
		step.Actor, step.Label = ActorAgent, agent
		step.Text = "Requested: " + title
		if a.Request != nil && a.Request.DurationSeconds > 0 {
			step.Text += " for " + (time.Duration(a.Request.DurationSeconds) * time.Second).String()
		}
		if a.Mode == "simulate" {
			step.Text += " (simulation only)"
		}
		step.Text += "."
	case contract.StateDenied:
		step.Actor, step.Label = ActorPlatform, "Platform"
		step.Text = "Refused the request."
		if a.Denial != nil {
			step.Text = "Refused the request: " + string(a.Denial.Code) + "."
		}
	case contract.StateAuthorized:
		step.Actor, step.Label = ActorPlatform, "Platform"
		step.Text = "Authorized the request under the agent's standing grant."
	case contract.StateApplied:
		step.Actor, step.Label = ActorGateway, "Gateway"
		step.Text = "Control is in force at the gateway."
		if a.Mode == "simulate" {
			step.Text = "Simulation is recording at the gateway. Traffic is still forwarded."
		}
	case contract.StateVerified:
		step.Actor, step.Label = ActorPlatform, "Platform"
		step.Text = "Verified by an independent probe through the gateway."
	case contract.StateVerificationFailed:
		step.Actor, step.Label = ActorPlatform, "Platform"
		step.Text = "Verification failed: the probe did not see the control."
	case contract.StateExpired:
		step.Actor, step.Label = ActorGateway, "Gateway"
		step.Text = "Control expired on time."
	case contract.StateRevoking:
		step.Actor, step.Label = ActorOperator, "Release"
		step.Text = "Release of the control was requested."
	case contract.StateReverted:
		step.Actor, step.Label = ActorGateway, "Gateway"
		step.Text = "Control released."
	case contract.StateFailed, contract.StateOutcomeUnknown:
		step.Actor, step.Label = ActorPlatform, "Platform"
		step.Text = "The control did not apply cleanly (" + d.To + ")."
	default:
		return Step{}, false
	}
	return step, true
}
