package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/drost-ai/sentry/internal/cli"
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
	fmt.Fprintf(w, "plan %s for installation %s (profile revision %d, owner %s)\n", plan.Digest[:16], plan.Installation, c.Revision, c.Owner)
	r := c.Release
	fmt.Fprintf(w, "release %s (%s: %s), source %s, linux/%s\n  runtime image %s (%s)\n  edge image %s (%s)\n", r.Version, r.Class, r.ClassNote, r.SourceCommit[:12], r.Arch, r.RuntimeImage, r.RuntimeID[:19], r.EdgeImage, r.EdgeID[:19])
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
		{"privilege", c.Privileges}, {"prepare", c.Prepare}, {"cutover", c.Cutover}, {"rollback", c.Rollback}, {"coverage", c.Coverage}} {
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
