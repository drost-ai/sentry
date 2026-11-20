package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/discovery"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/preview"
)

// StatusFormat identifies a customer installation status report.
const InstallStatusFormat = "drost.sentry.install-status.v1"

// InstallStatus is the operator's view of a customer installation. Each
// section is a separate fact: application traffic, capture, custody,
// authority, actions and restoration are never folded into one "healthy".
type InstallStatus struct {
	Format      string                     `json:"format"`
	At          time.Time                  `json:"at"`
	Install     StatusInstall              `json:"installation"`
	Traffic     StatusTraffic              `json:"traffic"`
	Capture     StatusCapture              `json:"capture"`
	Custody     StatusCustody              `json:"custody"`
	Authority   StatusAuthority            `json:"authority"`
	Actions     StatusActions              `json:"actions"`
	Agents      StatusAgents               `json:"agents"`
	Restoration StatusRestoration          `json:"restoration"`
	Components  []contract.ComponentHealth `json:"platform_components"`
	Problems    []string                   `json:"problems"`
}

// StatusInstall identifies what runs.
type StatusInstall struct {
	Activation                    string `json:"activation"`
	CaptureTransitionPhase        string `json:"capture_transition_phase,omitempty"`
	CaptureActivationAvailability string `json:"capture_activation_availability,omitempty"`
	ObservationStart              int64  `json:"observation_start_unix,omitempty"`
	Name                          string `json:"name"`
	Phase                         string `json:"phase"`
	ProfileRevision               int    `json:"profile_revision"`
	ProfileOwner                  string `json:"profile_owner"`
	// Release is the release the installation last prepared successfully
	// (what runs); ProfileRelease the one the profile names when that
	// differs (a change not yet prepared, or refused).
	Release        string   `json:"release"`
	ReleaseClass   string   `json:"release_class"`
	ProfileRelease string   `json:"profile_release,omitempty"`
	PlanDigest     string   `json:"applied_plan_digest"`
	ProfileDrift   bool     `json:"profile_drift"`
	ArtifactDrift  []string `json:"artifact_drift"`
	UnknownStep    string   `json:"interrupted_step,omitempty"`
	// HostSupport is the host's place in the release's support matrix
	// (built, eligible, development-tested or qualified on this tuple).
	HostSupport *preview.HostSupport `json:"host_support,omitempty"`
}

// StatusTraffic is the application path.
type StatusTraffic struct {
	ClientsConnect     string   `json:"clients_connect"`
	FrontDoorMode      string   `json:"front_door_mode"`
	GatewaysDown       []string `json:"gateways_down"`
	ConnectionsToGW    int64    `json:"connections_to_gateway"`
	Unavailable        int64    `json:"connections_without_route"`
	ApplicationAnswers string   `json:"application_answers"`
	OriginPublished    []string `json:"application_published_http_ports"`
}

// StatusCapture is what reaches custody.
type StatusCapture struct {
	DesiredFailurePolicy string   `json:"desired_active_capture_failure_policy,omitempty"`
	FailurePolicy        string   `json:"capture_failure_policy"`
	Producers            []string `json:"producers"`
	CaptureGapsLastHr    int      `json:"capture_gaps_last_hour"`
	SpoolBytes           int64    `json:"gateway_spool_bytes"`
	Detector             string   `json:"detector"`
}

// StatusCustody is local and archive custody.
type StatusCustody struct {
	Catalog     string  `json:"catalog"`
	Archive     string  `json:"archive"`
	StateBytes  int64   `json:"state_bytes"`
	FreeDiskGiB float64 `json:"state_disk_free_gib"`
}

// StatusAuthority is who may act.
type StatusAuthority struct {
	Grants []string `json:"standing_grants"`
}

// StatusActions separates applied from verified controls.
type StatusActions struct {
	Active             int      `json:"active"`
	Verified           int      `json:"verified"`
	AppliedUnverified  int      `json:"applied_not_verified"`
	VerificationFailed int      `json:"verification_failed"`
	ExpiringWithin10m  int      `json:"expiring_within_10_minutes"`
	Recent             []string `json:"recent"`
}

// StatusAgents reports agent activity Sentry can observe.
type StatusAgents struct {
	Note       string   `json:"note"`
	LastAction []string `json:"last_action_by_principal"`
}

// StatusRestoration is the emergency path and the platform's
// reconciliation of the front door's coverage-loss audit.
type StatusRestoration struct {
	Mode                string   `json:"mode"`
	Active              string   `json:"active,omitempty"`
	RetiredThrough      uint64   `json:"retired_through"`
	StatePending        string   `json:"state_pending,omitempty"`
	AuditHeadSeq        uint64   `json:"audit_head_seq"`
	Destination         string   `json:"destination"`
	Reconciliation      string   `json:"platform_reconciliation"`
	CoverageNotRestored []string `json:"platform_coverage_not_restored"`
}

func dirBytes(root string) int64 {
	var n int64
	filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// CustomerStatus collects the status report. Unreachable components are
// reported as problems, not as errors: status must work when parts are
// down.
func CustomerStatus(p *Profile) (*InstallStatus, error) {
	st := &InstallStatus{Format: InstallStatusFormat, At: time.Now().UTC(), Problems: []string{}}
	l := p.Layout()
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return nil, err
	}
	st.Install = StatusInstall{Activation: p.activation, ObservationStart: p.observationStart, Name: p.Installation, Phase: cp.Phase, ProfileRevision: p.Customer.Revision, ProfileOwner: p.Customer.Owner, PlanDigest: cp.PlanDigest, ArtifactDrift: []string{}}
	if c, err := loadCaptureTransition(l, p.Installation); err != nil {
		st.Problems = append(st.Problems, "capture checkpoint: "+err.Error())
	} else if c != nil {
		st.Install.CaptureTransitionPhase = string(c.Phase)
		if c.Phase == captureConfirmed && p.observing() {
			st.Problems = append(st.Problems, "confirmed capture has pending metadata publication")
		}
	}
	if e, err := discovery.HostEligibility(context.Background()); err == nil {
		st.Install.HostSupport = e.Support
	}
	if s := cp.unknownOutcome(); s != nil {
		st.Install.UnknownStep = s.Operation + "/" + s.Name
		st.Problems = append(st.Problems, "step "+st.Install.UnknownStep+" has no recorded outcome: run the same command again")
	}
	if r, err := p.release(); err == nil {
		st.Install.Release, st.Install.ReleaseClass = r.Verified.Manifest.Version, r.Verified.Manifest.Publisher.Class
	} else {
		st.Problems = append(st.Problems, "release: "+err.Error())
	}
	if cp.Release != nil && cp.Release.Version != st.Install.Release {
		st.Install.ProfileRelease, st.Install.Release, st.Install.ReleaseClass = st.Install.Release, cp.Release.Version, ""
		st.Problems = append(st.Problems, fmt.Sprintf("the installation runs release %s; the profile names %s, which is not prepared (an earlier prepare may have refused it: drostctl install checkpoints)", cp.Release.Version, st.Install.ProfileRelease))
	}
	if owned, err := LoadOwned(p); err == nil {
		// The plan apply last bound (the checkpoints name the plan of a
		// prepare in progress, which a refused one leaves behind).
		st.Install.PlanDigest = owned.PlanDigest
		st.Install.ProfileDrift = owned.ProfileDigest != p.Digest()
		if current, err := p.customerArtifactDigests(); err == nil {
			for name, want := range owned.Artifacts {
				if current[name] != want {
					st.Install.ArtifactDrift = append(st.Install.ArtifactDrift, name)
				}
			}
		}
		sort.Strings(st.Install.ArtifactDrift)
		if st.Install.ProfileDrift || len(st.Install.ArtifactDrift) > 0 {
			st.Problems = append(st.Problems, "the profile or its inputs changed since the applied plan: review drostctl install plan")
		}
	}
	// Traffic path.
	st.Traffic.ClientsConnect = p.Customer.FrontDoor.StagingListen + " (staging; not cut over)"
	if cp.CutoverDone {
		st.Traffic.ClientsConnect = p.Customer.FrontDoor.Listen
	}
	if ctl, err := emergency.NewClient("http://" + p.Customer.FrontDoor.ControlListen); err == nil {
		if fd, err := ctl.Status(context.Background(), true); err == nil {
			st.Traffic.FrontDoorMode = fd.Mode
			st.Traffic.ConnectionsToGW, st.Traffic.Unavailable = fd.Counters["to_gateway"], fd.Counters["unavailable"]
			st.Restoration = StatusRestoration{Mode: fd.Mode, RetiredThrough: fd.RetiredThrough, AuditHeadSeq: fd.AuditHeadSeq, Destination: "ready", CoverageNotRestored: []string{}}
			if fd.StatePending {
				st.Restoration.StatePending = "the front door's restoration state is not yet written to its state directory; it retries every second"
				if fd.RetiredThroughPending > fd.RetiredThrough {
					st.Restoration.StatePending += fmt.Sprintf(" (generation %d retired here, not yet committed: its closure receipt is withheld)", fd.RetiredThroughPending)
				}
				st.Problems = append(st.Problems, st.Restoration.StatePending+"; check the disk under the front door's state directory, then repeat drostctl emergency end")
			}
			if fd.Destination.ProbeError != "" {
				st.Restoration.Destination = "not ready: " + fd.Destination.ProbeError
				st.Problems = append(st.Problems, "restoration path not ready: "+fd.Destination.ProbeError)
			}
			if fd.Active != nil {
				st.Restoration.Active = fmt.Sprintf("%s generation %d until %s (%d connections): traffic bypasses capture and enforcement", fd.Active.RestorationID, fd.Active.Generation, fd.Active.ExpiresAt.Format(time.RFC3339), fd.Active.Connections)
				st.Problems = append(st.Problems, "operator restoration is open: "+st.Restoration.Active)
			}
		} else {
			st.Traffic.FrontDoorMode = "unreachable"
			st.Problems = append(st.Problems, "front door control unreachable: "+err.Error())
		}
	}
	if gws := p.frontDoorDownGateways(); len(gws) > 0 {
		st.Traffic.GatewaysDown = gws
		st.Problems = append(st.Problems, "the front door cannot reach gateway "+strings.Join(gws, ", "))
	}
	addr := p.Customer.FrontDoor.StagingListen
	if cp.CutoverDone {
		addr = p.Customer.FrontDoor.Listen
	}
	if c, err := p.customerClient(addr, 5*time.Second); err == nil {
		if resp, err := c.Get(p.appURL(p.adapterHealth())); err == nil {
			resp.Body.Close()
			st.Traffic.ApplicationAnswers = fmt.Sprintf("%s %d through %s", p.adapterHealth(), resp.StatusCode, addr)
			if resp.StatusCode >= 500 {
				st.Problems = append(st.Problems, "the application answers "+resp.Status+" through the front door")
			}
		} else {
			st.Traffic.ApplicationAnswers = "no answer: " + err.Error()
			st.Problems = append(st.Problems, "the application does not answer through the front door")
		}
	}
	if pub, err := p.publishedAppPorts(); err == nil {
		st.Traffic.OriginPublished = pub
		if cp.CutoverDone && len(pub) > 0 {
			st.Problems = append(st.Problems, "the application publishes its HTTP port around Sentry: "+strings.Join(pub, ", "))
		}
	}
	// Platform view.
	st.Capture.FailurePolicy = p.Gateway.CaptureFailurePolicy
	st.Capture.SpoolBytes = dirBytes(l.GatewayState)
	st.Custody.StateBytes = dirBytes(l.Root)
	if free, err := freeDiskGiB(l.Root); err == nil {
		st.Custody.FreeDiskGiB = free
		if free < 5 {
			st.Problems = append(st.Problems, fmt.Sprintf("only %.1f GiB free for evidence under %s", free, l.Root))
		}
	} else {
		st.Custody.FreeDiskGiB = -1
	}
	if p.observing() {
		st.Install.CaptureActivationAvailability = "unsupported_fit_and_capture_transition_unavailable"
		st.Capture.DesiredFailurePolicy = p.Gateway.CaptureFailurePolicy
		st.Capture.FailurePolicy = "forward_without_capture"
		st.Capture.Detector = "disabled during observation"
		st.Custody.Catalog, st.Custody.Archive = "inactive during observation", "inactive during observation"
		st.Authority.Grants = []string{}
		if err := p.verifyObservationProcesses(context.Background()); err != nil {
			st.Problems = append(st.Problems, "observation runtime: "+err.Error())
		}
		return st, nil
	}
	admin, err := p.adminClient()
	if err != nil {
		st.Problems = append(st.Problems, "admin credential: "+err.Error())
		return st, nil
	}
	ctx := context.Background()
	var h contract.Health
	if err := admin.Do(ctx, "GET", "/v1/health", nil, &h); err != nil {
		st.Problems = append(st.Problems, "platform unreachable: "+err.Error())
		return st, nil
	}
	st.Components = h.Components
	for _, c := range h.Components {
		switch {
		case strings.HasPrefix(c.Component, "producer:"):
			st.Capture.Producers = append(st.Capture.Producers, fmt.Sprintf("%s %s: %s", c.Component, c.Status, c.Detail))
		case c.Component == "detector":
			st.Capture.Detector = c.Status + ": " + c.Detail
		case c.Component == "catalog":
			st.Custody.Catalog = c.Detail
		case c.Component == "archive":
			st.Custody.Archive = c.Status + ": " + c.Detail
		}
		if c.Status == "degraded" {
			st.Problems = append(st.Problems, c.Component+" degraded: "+c.Detail)
		}
	}
	names := map[string]string{}
	var principals contract.PrincipalList
	if admin.Do(ctx, "GET", "/v1/admin/principals", nil, &principals) == nil {
		for _, pr := range principals.Principals {
			names[pr.PrincipalID] = pr.Name
		}
	}
	var grants contract.GrantList
	if admin.Do(ctx, "GET", "/v1/admin/grants", nil, &grants) == nil {
		for _, g := range grants.Grants {
			if g.Status == "active" {
				st.Authority.Grants = append(st.Authority.Grants, fmt.Sprintf("%s r%d to %s: %s", g.GrantID, g.Revision, names[g.Principal], strings.Join(g.Capabilities, ", ")))
			}
		}
		sort.Strings(st.Authority.Grants)
	}
	if st.Traffic.FrontDoorMode != "unreachable" && st.Traffic.FrontDoorMode != "" {
		p.restorationReconciliation(ctx, st, st.Restoration.RetiredThrough)
	}
	if reader, err := p.readerClient(); err == nil {
		since := time.Now().UTC().Add(-time.Hour)
		var page contract.ObservationPage
		if reader.Do(ctx, "POST", "/v1/observations/query", contract.ObservationQuery{Target: p.Target.ID, Since: &since, Kinds: []string{"capture_gap"}, Limit: 200}, &page) == nil {
			st.Capture.CaptureGapsLastHr = len(page.Observations)
			if len(page.Observations) > 0 {
				st.Problems = append(st.Problems, fmt.Sprintf("%d capture gaps in the last hour", len(page.Observations)))
			}
		}
		var actions contract.ActionList
		if reader.Do(ctx, "GET", "/v1/actions?target="+p.Target.ID+"&limit=200", nil, &actions) == nil {
			last := map[string]time.Time{}
			for _, a := range actions.Actions {
				if a.CreatedAt.After(last[a.Owner]) {
					last[a.Owner] = a.CreatedAt
				}
				switch a.State {
				case contract.StateVerified:
					st.Actions.Verified++
					st.Actions.Active++
				case contract.StateApplied, contract.StateDispatched, contract.StateAuthorized:
					st.Actions.AppliedUnverified++
					st.Actions.Active++
				case contract.StateVerificationFailed:
					st.Actions.VerificationFailed++
					st.Actions.Active++
					st.Problems = append(st.Problems, "action "+a.ActionID+" failed verification")
				}
				if a.ExpiresAt != nil && !contract.IsTerminalState(a.State) && time.Until(*a.ExpiresAt) < 10*time.Minute {
					st.Actions.ExpiringWithin10m++
				}
				if len(st.Actions.Recent) < 5 {
					st.Actions.Recent = append(st.Actions.Recent, fmt.Sprintf("%s %s %s", a.ActionID, a.State, a.CreatedAt.Format(time.RFC3339)))
				}
			}
			for owner, t := range last {
				name := names[owner]
				if name == "" {
					name = owner
				}
				st.Agents.LastAction = append(st.Agents.LastAction, name+" "+t.Format(time.RFC3339))
			}
			sort.Strings(st.Agents.LastAction)
		}
	}
	st.Agents.Note = "Sentry sees an agent only through its API calls and actions under its grant; it neither observes nor vouches for the agent's reasoning, and no agent activity is not a problem: capture, detection and escalation continue without one"
	return st, nil
}

// readerClient authenticates as the install-verifier principal (its
// grant covers the target) for scoped read queries.
func (p *Profile) readerClient() (*apiclient.Client, error) {
	token, err := apiclient.ReadTokenFile(filepath.Join(p.Layout().SecretsClients, "install-verifier.token"))
	if err != nil {
		return nil, err
	}
	return apiclient.New(p.Addresses().HostPlatformURL, token, nil), nil
}

// frontDoorDownGateways lists gateways the front door last failed to dial.
func (p *Profile) frontDoorDownGateways() []string {
	ctl, err := emergency.NewClient("http://" + p.Customer.FrontDoor.ControlListen)
	if err != nil {
		return nil
	}
	var raw struct {
		Gateways []struct {
			Name      string `json:"name"`
			Down      bool   `json:"down"`
			LastError string `json:"last_error"`
		} `json:"gateways"`
	}
	resp, err := ctl.HTTP.Get(ctl.BaseURL + "/v1/status")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	if json.Unmarshal(buf.Bytes(), &raw) != nil {
		return nil
	}
	var out []string
	for _, g := range raw.Gateways {
		if g.Down {
			out = append(out, g.Name+" ("+g.LastError+")")
		}
	}
	return out
}

func freeDiskGiB(path string) (float64, error) { return discovery.FreeGiB(path) }
