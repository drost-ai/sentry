package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/localctl"
)

const agentUsage = `usage: drostctl agent <command> -profile customer-profile.json [flags]

Onboard external agents (yours, a third party's or Drost's) as machine
principals with standing grants. Agents use the public HTTP API or the MCP
stdio bridge (sentry-mcp); neither carries administrative, deployment or
retention authority.

commands:
  create  -name NAME -dir DIR [-role defender|reader] [-capabilities a,b] [-modes simulate,enforce]
          [-max-duration S] [-max-actions-per-hour N] [-max-impact F] [-max-concurrent N]
          writes DIR/token (owner-only), DIR/agent.json (connection), DIR/sentry-mcp.json (bridge
          configuration) and DIR/mcp-client-example.json
  list    the onboarded agents and their state
  rotate  -name NAME: issue a new token; the old one stops working at once
  revoke  -name NAME -reason TEXT: revoke the grant and the principal, delete the token file
  test    -name NAME [-bridge path/to/sentry-mcp]: check HTTP access and, with -bridge, MCP
`

func agentCmd(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" {
		fmt.Fprint(stderr, agentUsage)
		return cli.ErrUsage
	}
	sub := args[0]
	flags := flag.NewFlagSet("agent "+sub, flag.ContinueOnError)
	flags.SetOutput(stderr)
	profilePath := flags.String("profile", "", "customer profile")
	name := flags.String("name", "", "agent name")
	dir := flags.String("dir", "", "directory for the agent's files")
	role := flags.String("role", contract.RoleDefender, "defender or reader")
	caps := flags.String("capabilities", "evidence.raw_read,assessment.submit,action.preview,action.gateway.request_deny", "granted capabilities")
	modes := flags.String("modes", "simulate,enforce", "allowed action modes")
	reason := flags.String("reason", "", "audited reason (revoke)")
	bridge := flags.String("bridge", "", "sentry-mcp binary for the MCP check (test)")
	c := localctl.DefaultAgentConstraints()
	flags.IntVar(&c.MaxDurationSeconds, "max-duration", c.MaxDurationSeconds, "longest control in seconds")
	flags.IntVar(&c.MaxActionsPerHour, "max-actions-per-hour", c.MaxActionsPerHour, "actions per hour")
	flags.Float64Var(&c.MaxImpactFraction, "max-impact", c.MaxImpactFraction, "largest previewed impact fraction")
	flags.IntVar(&c.MaxConcurrentActions, "max-concurrent", c.MaxConcurrentActions, "concurrently active controls")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	p, err := localctl.LoadProfile(*profilePath)
	if err != nil {
		return err
	}
	if p.Customer == nil {
		return fmt.Errorf("%s is not a customer profile", *profilePath)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	split := func(s string) []string {
		var out []string
		for _, f := range strings.Split(s, ",") {
			if f = strings.TrimSpace(f); f != "" {
				out = append(out, f)
			}
		}
		return out
	}
	switch sub {
	case "create":
		if *name == "" || *dir == "" {
			return fmt.Errorf("%w: create needs -name and -dir", cli.ErrUsage)
		}
		o := localctl.AgentOptions{Name: *name, Role: *role, Constraints: c, Dir: *dir}
		if *role == contract.RoleDefender {
			o.Capabilities, o.Modes = split(*caps), split(*modes)
		} else {
			for _, cap := range split(*caps) {
				if cap == "evidence.raw_read" {
					o.Capabilities = append(o.Capabilities, cap)
				}
			}
		}
		conn, err := localctl.CreateAgent(p, o, stdout)
		if err != nil {
			return err
		}
		return enc.Encode(conn)
	case "list":
		list, err := localctl.ListAgents(p)
		if err != nil {
			return err
		}
		return enc.Encode(list)
	case "rotate":
		return localctl.RotateAgent(p, *name, stdout)
	case "revoke":
		if *reason == "" {
			return fmt.Errorf("%w: revoke needs -reason", cli.ErrUsage)
		}
		return localctl.RevokeAgent(p, *name, *reason, stdout)
	case "test":
		rep, err := localctl.TestAgent(p, *name, *bridge)
		if rep != nil {
			enc.Encode(rep)
		}
		return err
	}
	fmt.Fprint(stderr, agentUsage)
	return fmt.Errorf("%w: unknown agent command %q", cli.ErrUsage, sub)
}
