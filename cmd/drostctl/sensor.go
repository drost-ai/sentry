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
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/sensorctl"
)

const sensorUsage = `usage: drostctl sensor <command> -profile <sensor-profile.json> [flags]

The Kubernetes sensor lifecycle (docs/kubernetes-sensors.md). Tetragon is the
customer's; drostctl reads it and never changes it, its policies, the CNI or
application images.

commands:
  validate   check the profile without contacting anything
  discover   read-only: cluster incarnation, nodes, Tetragon, observation policies, ownership (JSON)
  plan       the reviewable plan (-out plan.json to save it): sources, secrets by name, generated objects, digest
  apply      carry out a reviewed plan (-plan plan.json); refuses drift and objects it does not own
  verify     wait until every planned source states its planes covered (-timeout 3m) (JSON)
  status     owned objects, their UIDs and rollout, and current coverage (JSON)
  rotate     issue new sensor credentials into the Secrets and roll the agents
  remove     delete the recorded objects (UID-checked), retire sources, revoke credentials (-confirm)
`

func sensorCmd(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" {
		fmt.Fprint(stdout, sensorUsage)
		return nil
	}
	cmd := args[0]
	flags := flag.NewFlagSet("sensor "+cmd, flag.ContinueOnError)
	flags.SetOutput(stderr)
	profilePath := flags.String("profile", "", "sensor profile")
	out := flags.String("out", "", "plan: write the plan here")
	planPath := flags.String("plan", "", "apply: the reviewed plan")
	timeout := flags.Duration("timeout", 3*time.Minute, "verify: how long to wait")
	confirm := flags.Bool("confirm", false, "remove: confirm the deletion of the recorded objects")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *profilePath == "" {
		return fmt.Errorf("%w: -profile is required", cli.ErrUsage)
	}
	p, err := sensorctl.LoadProfile(*profilePath)
	if err != nil {
		return err
	}
	if cmd == "validate" {
		_, err := fmt.Fprintln(stdout, "sensor profile is valid")
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	k, err := sensorctl.LoadKubeconfig(p.Path(p.Kubernetes.Kubeconfig), p.Kubernetes.Context)
	if err != nil {
		return err
	}
	switch cmd {
	case "discover":
		f, err := sensorctl.Discover(ctx, p, k)
		if err != nil {
			return err
		}
		return writeJSON(stdout, f)
	case "plan":
		pl, err := sensorctl.BuildPlan(ctx, p, k)
		if err != nil {
			return err
		}
		if *out != "" {
			data, _ := json.MarshalIndent(pl, "", "  ")
			if err := os.WriteFile(*out, data, 0o600); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "plan %s written to %s: %d sources, %d objects, secrets %v\n", pl.Digest[:16], *out, len(pl.Sources), len(pl.Objects), pl.Secrets)
			for _, w := range pl.Warnings {
				fmt.Fprintln(stdout, "warning:", w)
			}
			return nil
		}
		return writeJSON(stdout, pl)
	case "apply":
		if *planPath == "" {
			return fmt.Errorf("%w: apply needs -plan (review a plan first)", cli.ErrUsage)
		}
		data, err := os.ReadFile(*planPath)
		if err != nil {
			return err
		}
		var pl sensorctl.Plan
		if err := json.Unmarshal(data, &pl); err != nil {
			return err
		}
		rep, err := sensorctl.Apply(ctx, p, k, &pl)
		for _, s := range rep.Steps {
			fmt.Fprintln(stdout, s)
		}
		return err
	case "verify":
		res, err := sensorctl.Verify(ctx, p, k, *timeout)
		if err != nil {
			return err
		}
		if err := writeJSON(stdout, res); err != nil {
			return err
		}
		if !res.OK {
			return errors.New("verification failed: some planned planes are not covered (see the reasons above)")
		}
		return nil
	case "status":
		res, err := sensorctl.Verify(ctx, p, k, 0)
		if err != nil {
			return err
		}
		st, _ := sensorctl.LoadState(p)
		return writeJSON(stdout, map[string]any{"state": st, "coverage": res})
	case "rotate":
		rep, err := sensorctl.Rotate(ctx, p, k)
		for _, s := range rep.Steps {
			fmt.Fprintln(stdout, s)
		}
		return err
	case "remove":
		if !*confirm {
			st, err := sensorctl.LoadState(p)
			if err != nil || st == nil {
				return errors.Join(err, errors.New("nothing applied"))
			}
			fmt.Fprintln(stdout, "remove would delete (UID-checked):")
			for _, o := range st.Objects {
				fmt.Fprintf(stdout, "  %s %s/%s uid %s\n", o.Kind, o.Namespace, o.Name, o.UID)
			}
			fmt.Fprintln(stdout, "and retire these sources and revoke their credentials (their records stay):")
			for _, pr := range st.Producers {
				fmt.Fprintf(stdout, "  %s/%s\n", pr.Target, pr.Producer)
			}
			return fmt.Errorf("%w: run again with -confirm to remove", cli.ErrUsage)
		}
		rep, err := sensorctl.Remove(ctx, p, k)
		for _, s := range rep.Steps {
			fmt.Fprintln(stdout, s)
		}
		return err
	}
	return fmt.Errorf("%w: unknown sensor command %q", cli.ErrUsage, cmd)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
