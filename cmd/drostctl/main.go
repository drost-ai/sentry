// Command drostctl manages the local Sentry foundation lifecycle.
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

func main() {
	cli.Main("drostctl", []cli.Command{
		{Name: "local", Summary: "manage a local foundation from a profile (validate|plan|apply|start|stop|restart|status|verify|recover|restoration)", Run: local},
		{Name: "agent", Summary: "onboard external agents: principals, standing grants, HTTP and MCP connection files (create|list|rotate|revoke|test)", Run: agentCmd},
		{Name: "discover", Summary: "read-only discovery of the host and a Compose application (-project NAME [-json])", Run: discoverCmd},
		{Name: "emergency", Summary: "operator emergency restoration through the independent front door (keygen|status|activate|end|audit|reconcile)", Run: emergencyCmd},
		{Name: "deps", Summary: "pinned third-party components: list, fetch to a cache, verify and load offline, status (list|fetch|verify|load|status)", Run: depsCmd},
		{Name: "release", Summary: "verify a release against your trust policy and load its images (verify|load)", Run: releaseCmd},
		{Name: "profile", Summary: "draft, validate and explain customer profiles; list adapters (draft|validate|adapters)", Run: profileCmd},
		{Name: "install", Summary: "customer Compose installation from a reviewed plan (plan|prepare|app-change|cutover|revert-cutover|verify|sizing-report|capture-plan|capture-preflight|activate|status|doctor|support-bundle|backup|recover|remove|purge|checkpoints|stop)", Run: installCmd},
		{Name: "activate", Summary: "review activation of an observing installation", Run: func(args []string, stdout, stderr io.Writer) error {
			return installCmd(append([]string{"activate"}, args...), stdout, stderr)
		}},
		{Name: "probe", Summary: "minimal HTTPS client for qualification client containers (-url -connect -ca [-cert -key] [-count] [-header])", Run: probeCmd},
		{Name: "support", Summary: "scan support material for secrets (scan [-seed-dir DIR] PATH...)", Run: supportCmd},
		{Name: "preview", Summary: "print the frozen customer Compose preview contract (contract [-json])", Run: previewCmd},
		{Name: "sensor", Summary: "Kubernetes sensor lifecycle from a reviewed plan (validate|discover|plan|apply|verify|status|rotate|remove)", Run: sensorCmd},
	})
}

const usage = `usage: drostctl local <command> -profile <profile.json> [flags]

commands:
  validate   check the profile without changing anything
  plan       print the reviewable plan (-out plan.json to save it)
  apply      create local keys, credentials and configs (-plan plan.json, or -auto-approve)
  start      start owned components and reconcile principals, grants and target config
  stop       stop owned components; evidence, keys and credentials are kept
  restart    stop then start
  status     processes, drift and platform health (JSON)
  verify     send a marked synthetic request and confirm capture end to end (JSON)
  recover    operator recovery: -op stop-new-actions|resume-actions|revoke-controls|restore-policy-set -reason text [-set-revision N]
  backup     online backup through the running platform: -reason text (prints the manifest; the backup is written
             under the platform state directory's backups/; archived objects and key material are backed up separately)
  restoration  emergency restoration around failed gateways (docs/gateway-policies.md):
             -op preflight                      the emergency key check to compare with the path executor's
             -op start -gateways a,b -reason text [-duration S] -out FILE   writes the activation to FILE
             -op end -id er_... -reason text -out FILE                       writes the retirement to FILE
             -op reissue -id er_... -reason text -out FILE                   writes the current token again (audited)
             -op confirm -id er_... -receipt FILE                            records the path's closure receipt
             -op list
             start, end and reissue keep FILE.pending until FILE is written; if one is
             interrupted, run the same command again to complete it
`

func local(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" {
		fmt.Fprint(stderr, usage)
		return cli.ErrUsage
	}
	sub := args[0]
	flags := flag.NewFlagSet("local "+sub, flag.ContinueOnError)
	flags.SetOutput(stderr)
	profilePath := flags.String("profile", "", "local profile file")
	planIn := flags.String("plan", "", "reviewed plan file (apply)")
	planOut := flags.String("out", "", "write the plan (plan) or the restoration token (restoration start, end, reissue) to this file")
	autoApprove := flags.Bool("auto-approve", false, "apply the freshly computed plan without a saved review (apply)")
	reader := flags.String("reader", "reader", "client principal used by verify")
	op := flags.String("op", "", "recovery operation (recover)")
	reason := flags.String("reason", "", "audited reason (recover)")
	setRev := flags.Uint64("set-revision", 0, "policy set revision to restore (recover restore-policy-set)")
	gateways := flags.String("gateways", "", "failed gateways, comma separated (restoration start)")
	duration := flags.Int("duration", 600, "restoration duration in seconds, 60 to 14400 (restoration start)")
	restID := flags.String("id", "", "restoration ID (restoration end, reissue, confirm)")
	receipt := flags.String("receipt", "", "file holding the path executor's closure receipt (restoration confirm)")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *profilePath == "" {
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("%w: -profile is required", cli.ErrUsage)
	}
	p, err := localctl.LoadProfile(*profilePath)
	if err != nil {
		return err
	}
	switch sub {
	case "validate":
		if err := p.Validate(); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "profile is valid")
		return nil
	case "plan":
		plan, err := localctl.BuildPlan(p)
		if err != nil {
			return err
		}
		printPlan(stdout, plan)
		if *planOut != "" {
			data, _ := json.MarshalIndent(plan, "", "  ")
			return os.WriteFile(*planOut, append(data, '\n'), 0o600)
		}
		return nil
	case "apply":
		var reviewed *localctl.Plan
		switch {
		case *planIn != "":
			data, err := os.ReadFile(*planIn)
			if err != nil {
				return err
			}
			reviewed = &localctl.Plan{}
			if err := json.Unmarshal(data, reviewed); err != nil {
				return err
			}
		case !*autoApprove:
			return fmt.Errorf("%w: apply needs -plan <reviewed plan> or -auto-approve", cli.ErrUsage)
		}
		plan, err := localctl.Apply(p, reviewed, stdout)
		if errors.Is(err, localctl.ErrPlanDrift) {
			return fmt.Errorf("%w; nothing was changed", err)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "applied plan %s\n", plan.Digest[:16])
		return nil
	case "start":
		return localctl.Start(p, stdout)
	case "stop":
		return localctl.Stop(p, stdout)
	case "restart":
		if err := localctl.Stop(p, stdout); err != nil {
			return err
		}
		return localctl.Start(p, stdout)
	case "status":
		rep, err := localctl.Status(p)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(rep)
	case "verify":
		rep, err := localctl.Verify(p, *reader)
		if err != nil {
			return err
		}
		if err := json.NewEncoder(stdout).Encode(rep); err != nil {
			return err
		}
		if !rep.Passed {
			return errors.New("verification failed")
		}
		return nil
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
	case "restoration":
		if *op == "" {
			return fmt.Errorf("%w: restoration needs -op", cli.ErrUsage)
		}
		o := localctl.RestorationOptions{Reason: *reason, DurationSeconds: *duration, ID: *restID, Out: *planOut, ReceiptFile: *receipt}
		if *gateways != "" {
			o.Gateways = strings.Split(*gateways, ",")
		}
		res, err := localctl.Restoration(p, *op, o)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(res)
	}
	fmt.Fprint(stderr, usage)
	return fmt.Errorf("%w: unknown local command %q", cli.ErrUsage, sub)
}

func printPlan(w io.Writer, plan *localctl.Plan) {
	fmt.Fprintf(w, "plan %s for installation %s (%s mode)\n", plan.Digest[:16], plan.Installation, plan.Mode)
	fmt.Fprintf(w, "state directory: %s\n", plan.StateDir)
	counts := map[string]int{}
	for _, r := range plan.Resources {
		counts[r.Action]++
		if r.Action != "keep" {
			fmt.Fprintf(w, "  %-6s %-7s %s\n", r.Action, r.Kind, r.Path)
		}
	}
	fmt.Fprintf(w, "resources: %d create, %d update, %d keep\n", counts["create"], counts["update"], counts["keep"])
	for _, set := range []map[string]string{plan.Binaries, plan.Artifacts} {
		names := make([]string, 0, len(set))
		for name := range set {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			verb, digest := "executes", set[name]
			if strings.HasPrefix(name, "tls_") {
				verb = "binds"
			}
			if len(digest) == 64 {
				digest = "sha256:" + digest[:16]
			}
			fmt.Fprintf(w, "%s %s %s\n", verb, name, digest)
		}
	}
	if c := plan.Catalog; c != nil {
		fmt.Fprintf(w, "catalog: %s%s (%s)\n", c.Backend, map[bool]string{true: " schema " + c.Schema, false: ""}[c.Schema != ""], c.Note)
	}
	if a := plan.Archive; a != nil {
		fmt.Fprintf(w, "archive: %s at %s; keys: %s\n", a.Adapter, a.Location, a.Keys)
		if a.PreservationKeys != "" {
			fmt.Fprintf(w, "  preservation keys: %s\n", a.PreservationKeys)
		}
		for _, f := range a.Credentials {
			fmt.Fprintf(w, "  credentials file: %s\n", f)
		}
		fmt.Fprintf(w, "  %s\n", a.Note)
	}
	if e := plan.Edge; e != nil {
		fmt.Fprintf(w, "edge profile %s; clients connect to %s\n", e.Profile, e.ClientsConnect)
		for _, section := range []struct {
			name string
			m    any
		}{{"tls", e.TLS}, {"trust", e.Trust}, {"protocols", e.Protocols}, {"body inspection", e.Inspection}, {"two-source", e.TwoSource}, {"gateways", e.Gateways}} {
			data, _ := json.Marshal(section.m)
			if string(data) != "null" && string(data) != "{}" {
				fmt.Fprintf(w, "  %s: %s\n", section.name, data)
			}
		}
		fmt.Fprintf(w, "  capture failure policy: %s; live publication: %s\n", e.CaptureFailure, e.Live)
		for _, r := range e.Recovery {
			fmt.Fprintf(w, "  recovery: %s\n", r)
		}
		fmt.Fprintf(w, "  bypass: %s\n", e.Bypass)
	}
	for _, pp := range plan.Processes {
		fmt.Fprintf(w, "process %s: %s %s (listen %s)\n", pp.Name, pp.Binary, strings.Join(pp.Args, " "), strings.Join(pp.Listen, ","))
	}
	for _, r := range plan.Reconcile {
		fmt.Fprintf(w, "reconcile at start: %s\n", r)
	}
	for _, r := range plan.Unsupported {
		fmt.Fprintf(w, "not performed: %s\n", r)
	}
}
