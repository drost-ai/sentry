package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/discovery"
	"github.com/drost-ai/sentry/internal/localctl"
)

const installUsage = `usage: drostctl install <command> -profile customer-profile.json [flags]

Customer Compose installation (docs/customer-installation.md). Every
mutating command needs the reviewed plan; the application change is
approved separately.

commands:
  plan            print the reviewable plan (-out plan.json to save it)
  prepare         -plan plan.json: verify and load the release, create state, start the edge
                  and runtime projects and verify the path through the staging port; client
                  traffic does not move. Run it again to resume after an interruption.
  app-change      compute the application change (remove the published HTTP port) bound to
                  the application's Compose files; -out change.json to save it for approval
  cutover         -plan plan.json -app-change change.json|manual: apply the approved change, open
                  the front door's client listener, verify the path and the closed origin;
                  restores the prior exposure on failure
  revert-cutover  restore the application's files and exposure and close the client listener
  verify          check the installation end to end through the client path (JSON report):
                  application, TLS, Host and scheme, evidence and client identity, closed origin,
                  and a harmless scoped deny that is verified, observed and released
                  [-client-network NET -client-ips A,B: two client containers on a declared network]
  sizing-report   -sizing-review review.json [-storage-inventory storage.json] [-out report.json]
                  [-accepted-fit fit.json -workload-evidence review-evidence -plan observing.json -capture-plan capture.json -recheck placement.json] [-host-support host.json]
                  read the installed observation store
  activate        -plan plan.json -sizing-review review.json -report report.json -confirm NAME
                  -capture-plan capture.json -recheck placement.json
                  activate capture after a supported fit and reviewed placement
  capture-rollback -confirm NAME: restore observing with the retained capture review
  capture-plan    review inactive capture targets from -plan observing.json
                  -required-bytes roles.json [-physical-allocation allocation.json]
                  -containerd-root DIR -minimum-device-free BYTES
  capture-preflight -plan observing.json -capture-plan capture.json [-recheck placement.json]
                  inspect real inactive placement and space without starting capture
  storage         inventory backing filesystems for sizing (JSON)
                  [-containerd-root DIR] [-backup-dir DIR] [-required-bytes sizing-by-role.json]
  status          application path, capture, custody, authority, actions and restoration (-json)
  doctor          readiness diagnostics with repairs; exits non-zero on an error (-json)
  support-bundle  -out bundle.tar.gz [-log-lines 400]: summaries and redacted logs for support,
                  scanned for this installation's secrets before it is kept
  remove          remove the runtime and edge projects and their networks; keeps state, evidence,
                  keys and data volumes (-restore-application reverts a cutover first)
  purge           -confirm NAME: after remove, delete the state directory and data volumes
  backup          -reason TEXT: online backup through the platform (written under the state directory)
  recover         -op stop-new-actions|resume-actions|revoke-controls|restore-policy-set -reason TEXT
                  [-set-revision N]: operator recovery; policy rollback needs no gateway restart
  checkpoints     print the installation's checkpoint log
  stop            stop the runtime project (-edge also stops the front door); state is kept
`

func installCmd(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" {
		fmt.Fprint(stderr, installUsage)
		return cli.ErrUsage
	}
	sub := args[0]
	flags := flag.NewFlagSet("install "+sub, flag.ContinueOnError)
	flags.SetOutput(stderr)
	profilePath := flags.String("profile", "", "customer profile")
	planIn := flags.String("plan", "", "reviewed plan")
	out := flags.String("out", "", "write the plan or change plan here")
	appChange := flags.String("app-change", "", "approved application change plan file, or manual")
	edge := flags.Bool("edge", false, "stop: also stop the front door")
	asJSON := flags.Bool("json", false, "plan: print JSON")
	clientNet := flags.String("client-network", "", "verify: a client network the front door joined")
	clientIPs := flags.String("client-ips", "", "verify: client addresses on -client-network, comma separated")
	skipAction := flags.Bool("skip-action", false, "verify: leave out the scoped deny")
	logLines := flags.Int("log-lines", 400, "support-bundle: log lines per container")
	restoreApp := flags.Bool("restore-application", false, "remove: revert a cutover first")
	confirm := flags.String("confirm", "", "installation name for activation, capture rollback or purge")
	reason := flags.String("reason", "", "backup, recover: audited reason")
	op := flags.String("op", "", "recover: operation")
	containerdRoot := flags.String("containerd-root", "", "storage: verified effective root of the running containerd daemon")
	backupDir := flags.String("backup-dir", "", "storage: operator's backup filesystem path")
	requiredBytes := flags.String("required-bytes", "", "storage: JSON map of incremental required bytes by storage role")
	sizingReview := flags.String("sizing-review", "", "operator-reviewed sizing assumptions")
	workloadEvidence := flags.String("workload-evidence", "", "local evidence for the reviewed sizing workload")
	hostSupport := flags.String("host-support", "", "independently reviewed signed host-support package")
	acceptedFit := flags.String("accepted-fit", "", "trusted signed sizing calibration and holdout evidence")
	sizingReport := flags.String("report", "", "reviewed installed sizing report")
	storageInventory := flags.String("storage-inventory", "", "storage snapshot used in the sizing report")

	capturePath := flags.String("capture-plan", "", "reviewed inactive capture plan")
	recheckPath := flags.String("recheck", "", "prior capture placement receipt to recheck")
	physicalAllocation := flags.String("physical-allocation", "", "capture-plan: reviewed device groups and shared reserves")
	minimumFree := flags.Uint64("minimum-device-free", 0, "reviewed minimum free bytes remaining per device")
	setRev := flags.Uint64("set-revision", 0, "recover restore-policy-set: revision")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *profilePath == "" {
		return fmt.Errorf("%w: -profile is required", cli.ErrUsage)
	}
	p, err := localctl.LoadProfile(*profilePath)
	if err != nil {
		return err
	}
	if p.Customer == nil {
		return fmt.Errorf("%s is not a customer profile (format %s); use drostctl local for local profiles", *profilePath, localctl.CustomerProfileFormat)
	}
	readPlan := func() (*localctl.Plan, error) {
		if *planIn == "" {
			return nil, fmt.Errorf("%w: -plan is required", cli.ErrUsage)
		}
		data, err := os.ReadFile(*planIn)
		if err != nil {
			return nil, err
		}
		var plan localctl.Plan
		return &plan, json.Unmarshal(data, &plan)
	}
	switch sub {
	case "plan":
		if err := p.Validate(); err != nil {
			return err
		}
		plan, err := localctl.BuildPlan(p)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			enc.Encode(plan)
		} else {
			printCustomerPlan(stdout, plan)
		}
		if *out != "" {
			return localctl.SavePlanFile(*out, plan)
		}
		return nil
	case "prepare":
		plan, err := readPlan()
		if err != nil {
			return err
		}
		if err := localctl.Prepare(p, plan, stdout); err != nil {
			if errors.Is(err, localctl.ErrPlanDrift) {
				return fmt.Errorf("%w; nothing was changed", err)
			}
			return err
		}
		if cp, err := localctl.LoadCheckpoints(p); err == nil && cp.CutoverDone {
			fmt.Fprintln(stdout, "prepared: Sentry is running and verified; the client listener stays as cut over")
		} else {
			fmt.Fprintln(stdout, "prepared: Sentry is running and verified through the staging port; client traffic has not moved")
		}
		return nil
	case "app-change":
		c, err := localctl.PlanAppChange(p)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "application change %s for %s/%s\n", c.Digest[:16], c.Project, c.Service)
		for _, f := range c.Files {
			if f.Diff != "" {
				fmt.Fprint(stdout, f.Diff)
			}
		}
		fmt.Fprintf(stdout, "check: %s\nthen: %s\n", c.Verified, strings.Join(c.Recreate, " "))
		if len(c.Inputs) > 0 {
			fmt.Fprintf(stdout, "bound inputs (digests; any change needs a fresh review): .env %s, resolved service configuration %s\n", short(c.Inputs["dotenv"]), short(c.Inputs["resolved_service_config"]))
		}
		if len(c.Remaining) > 0 {
			fmt.Fprintf(stdout, "still published (outside the HTTP perimeter Sentry covers): %s\n", strings.Join(c.Remaining, ", "))
		}
		if *out != "" {
			return localctl.SavePlanFile(*out, c)
		}
		return nil
	case "cutover":
		plan, err := readPlan()
		if err != nil {
			return err
		}
		var o localctl.CutoverOptions
		switch *appChange {
		case "":
			return fmt.Errorf("%w: -app-change is required (the approved change plan file, or manual)", cli.ErrUsage)
		case "manual":
			o.Manual = true
		default:
			if o.AppChange, err = localctl.AppChangeFromFile(*appChange); err != nil {
				return err
			}
		}
		if err := localctl.Cutover(p, plan, o, stdout); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "cut over: clients reach %s through the front door and Sentry; next: drostctl install verify\n", p.Customer.FrontDoor.Listen)
		return nil
	case "verify":
		o := localctl.CustomerVerifyOptions{ClientNetwork: *clientNet, SkipAction: *skipAction}
		if *clientIPs != "" {
			o.ClientIPs = strings.Split(*clientIPs, ",")
		}
		rep, err := localctl.VerifyCustomer(p, o)
		if rep != nil {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			enc.Encode(rep)
		}
		if err != nil {
			return err
		}
		if !rep.Passed {
			return errors.New("verification failed")
		}
		return nil
	case "capture-rollback":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		return localctl.RollbackCapture(ctx, p, *confirm, stdout)
	case "sizing-report", "activate":
		if *sizingReview == "" {
			return fmt.Errorf("%w: -sizing-review is required", cli.ErrUsage)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		inputs := localctl.ObservationReportInputs{ReviewPath: *sizingReview, InventoryPath: *storageInventory, AcceptedFitPath: *acceptedFit,
			WorkloadEvidencePath: *workloadEvidence, HostSupportPath: *hostSupport,
			CapturePlanPath: *capturePath, CapturePlacementPath: *recheckPath, Progress: stdout}
		if sub == "activate" {
			if *sizingReport == "" || *confirm == "" {
				return fmt.Errorf("%w: activation needs -report and -confirm", cli.ErrUsage)
			}
			reviewed, err := readPlan()
			if err != nil {
				return err
			}
			return localctl.AuthorizeActivation(ctx, p, reviewed, *sizingReport, inputs, *confirm)
		}
		if *acceptedFit != "" {
			reviewed, err := readPlan()
			if err != nil {
				return err
			}
			inputs.ObservingPlan = reviewed
		}
		report, err := localctl.ObservationReport(ctx, p, inputs, time.Now())
		if err != nil {
			return err
		}
		if *out != "" {
			return localctl.SavePlanFile(*out, report)
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	case "capture-plan", "capture-preflight":
		observing, err := readPlan()
		if err != nil {
			return err
		}
		var result any
		if sub == "capture-plan" {
			data, err := os.ReadFile(*requiredBytes)
			if err != nil {
				return err
			}
			opts := localctl.CapturePlanningOptions{ContainerdRoot: *containerdRoot, BackupDir: *backupDir,
				MinimumDeviceFreeBytes: *minimumFree}
			if err := json.Unmarshal(data, &opts.RequiredBytes); err != nil {
				return fmt.Errorf("capture planning amounts: %w", err)
			}
			if *physicalAllocation != "" {
				allocation, err := localctl.ReadCapturePhysicalAllocation(*physicalAllocation)
				if err != nil {
					return err
				}
				opts.PhysicalAllocation = &allocation
			}
			result, err = localctl.BuildCapturePlan(p, observing, opts)
			if err != nil {
				return err
			}
		} else {
			plan, err := localctl.ReadCapturePlan(*capturePath)
			if err != nil {
				return err
			}
			var prior *localctl.CapturePlacement
			if *recheckPath != "" {
				receipt, err := localctl.ReadCapturePlacement(*recheckPath)
				if err != nil {
					return err
				}
				prior = &receipt
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			result, err = localctl.CheckCapturePlacementWithHostSupport(ctx, p, observing, plan, prior, *hostSupport)
			if err != nil {
				return err
			}
		}
		if *out != "" {
			return localctl.SavePlanFile(*out, result)
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	case "storage":
		opts := localctl.StorageInventoryOptions{ContainerdRoot: *containerdRoot, BackupDir: *backupDir}
		if *requiredBytes != "" {
			data, err := os.ReadFile(*requiredBytes)
			if err != nil {
				return err
			}
			if err := json.Unmarshal(data, &opts.RequiredBytes); err != nil {
				return fmt.Errorf("storage requirements: %w", err)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		report, err := localctl.CustomerStorageInventory(ctx, p, opts)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	case "status":
		st, err := localctl.CustomerStatus(p)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		printCustomerStatus(stdout, st)
		return nil
	case "doctor":
		checks := localctl.CustomerDoctor(p)
		failed := false
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			enc.Encode(checks)
		}
		for _, c := range checks {
			if !*asJSON {
				fmt.Fprintf(stdout, "%-8s %-28s %s\n", c.Status, c.Check, c.Detail)
				if c.Repair != "" {
					fmt.Fprintf(stdout, "         repair: %s\n", c.Repair)
				}
			}
			failed = failed || c.Status == "error"
		}
		if failed {
			return errors.New("doctor found errors")
		}
		return nil
	case "support-bundle":
		if *out == "" {
			return fmt.Errorf("%w: -out is required", cli.ErrUsage)
		}
		findings, err := localctl.SupportBundle(p, *out, *logLines)
		for _, f := range findings {
			fmt.Fprintf(stderr, "withheld: %s: %s\n", f.Path, f.What)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "support bundle %s written and scanned: no secret of this installation, key or token format found\n", *out)
		return nil
	case "remove":
		return localctl.RemoveCustomer(p, *restoreApp, stdout)
	case "purge":
		return localctl.PurgeCustomer(p, *confirm, stdout)
	case "backup":
		if *reason == "" {
			return fmt.Errorf("%w: backup needs -reason", cli.ErrUsage)
		}
		m, err := localctl.Backup(p, *reason)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(m)
	case "recover":
		if *op == "" || *reason == "" {
			return fmt.Errorf("%w: recover needs -op and -reason", cli.ErrUsage)
		}
		res, err := localctl.Recover(p, *op, *reason, *setRev)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(res)
	case "revert-cutover":
		return localctl.RevertCutover(p, stdout)
	case "checkpoints":
		cp, err := localctl.LoadCheckpoints(p)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(cp)
	case "stop":
		return localctl.StopCustomer(p, *edge, stdout)
	}
	fmt.Fprint(stderr, installUsage)
	return fmt.Errorf("%w: unknown install command %q", cli.ErrUsage, sub)
}

func printCustomerPlan(w io.Writer, plan *localctl.Plan) {
	c := plan.Customer
	fmt.Fprintf(w, "plan %s for installation %s, activation %s (profile revision %d, owner %s)\n", plan.Digest[:16], plan.Installation, plan.Activation, c.Revision, c.Owner)
	r := c.Release
	fmt.Fprintf(w, "release %s (%s: %s), source %s, linux/%s\n  runtime image %s (%s)\n  edge image %s (%s)\n", r.Version, r.Class, r.ClassNote, r.SourceCommit[:12], r.Arch, r.RuntimeImage, r.RuntimeID[:19], r.EdgeImage, r.EdgeID[:19])
	if e, err := discovery.HostEligibility(context.Background()); err == nil {
		fmt.Fprintf(w, "host: %s (%s)", e.Status, e.Platform)
		if len(e.Reasons) > 0 {
			fmt.Fprintf(w, ": %s", strings.Join(e.Reasons, "; "))
		}
		if e.Status == discovery.StatusIneligible {
			fmt.Fprint(w, " [prepare refuses a first installation on this host]")
		}
		fmt.Fprintln(w)
	}
	if rc := c.ReleaseChange; rc != nil {
		maintenance := ""
		if rc.PlannedMaintenance {
			maintenance = fmt.Sprintf(" [PLANNED MAINTENANCE: front door recreated, client outage budget %d s]", rc.ClientOutageBudgetSeconds)
		}
		fmt.Fprintf(w, "release change: %s %s -> %s%s\n  schema: %s\n  canary: %s\n  downtime: %s\n  data: %s\n", rc.Kind, rc.From, rc.To, maintenance, rc.Schema, rc.Canary, rc.Downtime, rc.DataNote)
	}
	fmt.Fprintf(w, "adapter %s (owner %s)\n", c.Adapter["ref"], c.Adapter["owner"])
	a := c.Application
	fmt.Fprintf(w, "application %s/%s at %s on network %s, hostname %s\n", a.Project, a.Service, a.Upstream, a.Network, a.Hostname)
	for f, d := range a.ComposeFiles {
		fmt.Fprintf(w, "  compose file %s sha256:%.16s\n", f, d)
	}
	fmt.Fprintf(w, "  %s\n", a.Change)
	for _, s := range a.Settings {
		fmt.Fprintf(w, "  application setting: %s\n", s)
	}
	f := c.FrontDoor
	fmt.Fprintf(w, "front door: clients %s after cutover; staging %s and control %s (loopback); edge network %s, front door %s, gateway trusts PROXY v2 from %s only\n", f.ClientsConnect, f.Staging, f.Control, f.Subnet, f.Address, f.TrustedSender)
	fmt.Fprintf(w, "  operator restoration keys %s; receipt key %s\n", strings.Join(f.OperatorKeys, ", "), f.ReceiptKey)
	tlsKeys := make([]string, 0, len(c.TLS))
	for k := range c.TLS {
		tlsKeys = append(tlsKeys, k)
	}
	sort.Strings(tlsKeys)
	for _, k := range tlsKeys {
		fmt.Fprintf(w, "tls %s: %s\n", k, c.TLS[k])
	}
	if cat := plan.Catalog; cat != nil {
		fmt.Fprintf(w, "catalog: %s (%s)\n", cat.Backend, cat.Note)
	}
	for _, g := range c.Grants {
		fmt.Fprintf(w, "standing grant: %s\n", g)
	}
	for _, section := range []struct {
		name  string
		items []string
	}{{"owned", c.Ownership.Owned}, {"joined, not owned", c.Ownership.Joined}, {"changed only by approved change plan", c.Ownership.Changed}, {"untouched", c.Ownership.Untouched},
		{"privilege", c.Privileges}, {"prepare", c.Prepare}, {"cutover", c.Cutover}, {"rollback", c.Rollback}, {"dependencies", c.Dependencies}, {"coverage", c.Coverage}} {
		for _, it := range section.items {
			fmt.Fprintf(w, "%s: %s\n", section.name, it)
		}
	}
	fmt.Fprintf(w, "downtime: %s\n", c.Downtime)
	names := make([]string, 0, len(plan.Artifacts))
	for n := range plan.Artifacts {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "binds %s %.24s\n", n, plan.Artifacts[n])
	}
	for _, r := range plan.Reconcile {
		fmt.Fprintf(w, "reconcile at prepare: %s\n", r)
	}
	for _, r := range plan.Unsupported {
		fmt.Fprintf(w, "not performed: %s\n", r)
	}
}

func printCustomerStatus(w io.Writer, st *localctl.InstallStatus) {
	i := st.Install
	rel := i.Release
	if i.ReleaseClass != "" {
		rel += " (" + i.ReleaseClass + ")"
	}
	fmt.Fprintf(w, "installation %s: phase %s, activation %s, release %s, profile revision %d (%s), plan %.16s\n", i.Name, i.Phase, i.Activation, rel, i.ProfileRevision, i.ProfileOwner, i.PlanDigest)
	if i.CaptureTransitionPhase != "" {
		fmt.Fprintf(w, "capture transition %s\n", i.CaptureTransitionPhase)
	}
	if i.Activation == localctl.ActivationObserving {
		fmt.Fprintf(w, "observation forwards without capture; desired active policy %s\n", st.Capture.DesiredFailurePolicy)
		fmt.Fprintln(w, "capture activation unavailable with the installed calibration and release")
	}
	if i.ProfileRelease != "" {
		fmt.Fprintf(w, "  the profile names release %s (not prepared)\n", i.ProfileRelease)
	}
	if h := i.HostSupport; h != nil {
		fmt.Fprintf(w, "host support: %s (%s)\n", h.Level, h.Statement)
	}
	t := st.Traffic
	fmt.Fprintf(w, "traffic: clients %s; front door %s; %d connections to the gateway, %d without a route; application %s\n", t.ClientsConnect, t.FrontDoorMode, t.ConnectionsToGW, t.Unavailable, t.ApplicationAnswers)
	if len(t.OriginPublished) > 0 {
		fmt.Fprintf(w, "  application publishes %s\n", strings.Join(t.OriginPublished, ", "))
	}
	c := st.Capture
	fmt.Fprintf(w, "capture: policy %s; %d capture gaps in the last hour; gateway spool %d bytes; detector %s\n", c.FailurePolicy, c.CaptureGapsLastHr, c.SpoolBytes, c.Detector)
	for _, pr := range c.Producers {
		fmt.Fprintf(w, "  %s\n", pr)
	}
	cu := st.Custody
	fmt.Fprintf(w, "custody: catalog %s; archive %s; state %d bytes, %.1f GiB free\n", cu.Catalog, cu.Archive, cu.StateBytes, cu.FreeDiskGiB)
	for _, g := range st.Authority.Grants {
		fmt.Fprintf(w, "grant: %s\n", g)
	}
	a := st.Actions
	fmt.Fprintf(w, "actions: %d active (%d verified, %d applied not yet verified, %d failed verification), %d expiring within 10 minutes\n", a.Active, a.Verified, a.AppliedUnverified, a.VerificationFailed, a.ExpiringWithin10m)
	fmt.Fprintf(w, "agents: %s\n", st.Agents.Note)
	for _, l := range st.Agents.LastAction {
		fmt.Fprintf(w, "  last action by %s\n", l)
	}
	r := st.Restoration
	fmt.Fprintf(w, "restoration: front door mode %s, retired through generation %d, destination %s\n", r.Mode, r.RetiredThrough, r.Destination)
	if r.Active != "" {
		fmt.Fprintf(w, "  OPEN: %s\n", r.Active)
	}
	if r.StatePending != "" {
		fmt.Fprintf(w, "  NOT YET DURABLE: %s\n", r.StatePending)
	}
	if r.Reconciliation != "" {
		fmt.Fprintf(w, "  coverage-loss audit: %d entries at the front door; %s\n", r.AuditHeadSeq, r.Reconciliation)
	}
	for _, c := range r.CoverageNotRestored {
		fmt.Fprintf(w, "  coverage not restored on the platform: %s\n", c)
	}
	for _, p := range st.Problems {
		fmt.Fprintf(w, "problem: %s\n", p)
	}
	if len(st.Problems) == 0 {
		fmt.Fprintln(w, "no problems found")
	}
}

// short abbreviates a digest for display.
func short(d string) string {
	if len(d) > 16 {
		return d[:16]
	}
	return d
}
