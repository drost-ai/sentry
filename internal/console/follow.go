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

// followedEvents are the journal event types the console reads.
var followedEvents = strings.Join([]string{
	contract.EventObservationRecorded, contract.EventIncidentRevised, contract.EventEscalationRaised,
	contract.EventAssessmentRecorded, contract.EventActionTransitioned,
}, ",")

const (
	defaultReadBudget = 200
	defaultWait       = 25 * time.Second
	backfillPages     = 5
	rawReadReason     = "operator console: request line of a flagged request"
)

// Follower keeps a State current from the public API. It only reads: every
// call is one a reader principal may make, and raw evidence is read through
// the audited route only for requests an incident cites.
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
	// RevealFlagged reads the raw request line of flagged requests when the
	// console's grant has evidence.raw_read.
	RevealFlagged bool
	// Wait is the long-poll duration. Zero means the default.
	Wait time.Duration

	rawReads     bool
	budgetSecond int64
	budgetUsed   int
	live         bool
}

func (f *Follower) logf(format string, args ...any) {
	if f.Logf != nil {
		f.Logf(format, args...)
	}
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
	f.State.SetRawReads(f.rawReads && f.RevealFlagged)

	// The head is found before the backfill, so nothing between the two is
	// missed; what both return is ingested once.
	cursor, err := f.seekHead(ctx, caps.Installation)
	if err != nil {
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
		page, err := f.events(ctx, cursor, contract.MaxEventBatch, wait, followedEvents)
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

// seekHead returns a cursor at the end of the journal. The API has no "start
// from now": the console pages forward with a filter that matches almost
// nothing, which costs one bounded scan per call. An empty cursor is below
// the floor of a pruned journal; only then is a cursor built at the floor.
func (f *Follower) seekHead(ctx context.Context, installation string) (string, error) {
	cursor := ""
	for {
		page, err := f.events(ctx, cursor, 1, 0, contract.EventPlatformRestored)
		if cursor == "" && apiclient.Code(err) == contract.ErrCursorExpired {
			var apiErr *apiclient.Error
			errors.As(err, &apiErr)
			floor, perr := strconv.ParseUint(apiErr.Body.Details["floor_sequence"], 10, 64)
			if perr != nil {
				return "", err
			}
			cursor = contract.Cursor{Installation: installation, Sequence: floor}.Encode()
			continue
		}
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
	if err := f.API.Do(ctx, "GET", "/v1/actions?limit=50&target="+url.QueryEscape(f.Target), nil, &actions); err != nil {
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
			f.State.Observe(obs)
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
		f.State.Observe(obs)
	case contract.EventIncidentRevised:
		return f.incident(ctx, ev.Subject.ID)
	case contract.EventEscalationRaised:
		var data contract.EscalationEventData
		if err := json.Unmarshal(ev.Data, &data); err != nil {
			return nil
		}
		f.State.AddStep(ev.EventID, Step{At: data.EscalatedAt, Actor: ActorPlatform, Label: "Platform", Text: escalationText(data)})
	case contract.EventAssessmentRecorded:
		var a contract.Assessment
		if err := f.API.Do(ctx, "GET", "/v1/assessments/"+ev.Subject.ID, nil, &a); err != nil {
			if gone(err) {
				return nil
			}
			return err
		}
		label := a.AgentName
		if label == "" {
			label = "agent"
		}
		f.State.AddStep(ev.EventID, Step{At: a.RecordedAt, Actor: ActorAgent, Label: label,
			Text: fmt.Sprintf("Recorded an assessment (%s, %s confidence) citing %d evidence records.", a.Verdict, a.Confidence, len(a.Citations))})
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

// spend takes one detailed read from this second's budget.
func (f *Follower) spend() bool {
	budget := f.ReadBudget
	if budget <= 0 {
		budget = defaultReadBudget
	}
	if now := time.Now().Unix(); now != f.budgetSecond {
		f.budgetSecond, f.budgetUsed = now, 0
	}
	if f.budgetUsed >= budget {
		return false
	}
	f.budgetUsed++
	return true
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
	if !f.rawReads || !f.RevealFlagged {
		return nil
	}
	// Every raw read is audited. Only an incident that is still active is
	// shown, so only its requests are worth reading; a restart must not
	// re-read the evidence of every incident the target ever had.
	last := rev.Timing.LastObservedAt
	if last.IsZero() {
		last = rev.Timing.RevisedAt
	}
	if time.Since(last) > activeIncident {
		return nil
	}
	for _, evidenceID := range fresh {
		var raw contract.RawEvidence
		err := f.API.Do(ctx, "POST", "/v1/evidence/"+evidenceID+"/access", contract.RawAccessRequest{Reason: rawReadReason}, &raw)
		if err != nil {
			if gone(err) {
				continue
			}
			return err
		}
		if raw.Record.HTTP != nil {
			f.State.RawPath(evidenceID, raw.Record.HTTP.Request.RequestURI)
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
	step := Step{At: at}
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
