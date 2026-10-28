// Command sentry-mcp is the MCP stdio bridge to Drost Sentry's public API:
// an agent's MCP client runs it as a subprocess with a configuration that
// names one machine principal. It holds no other credential and offers
// only the public evidence, event, assessment and action operations that
// principal may use.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os/signal"
	"syscall"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/mcpbridge"
)

func main() {
	cli.Main("sentry-mcp", []cli.Command{
		{Name: "serve", Summary: "serve MCP on stdin and stdout (-config bridge.json)", Run: serve},
		{Name: "check", Summary: "authenticate and list the tools the configured principal gets (-config bridge.json)", Run: check},
	})
}

func load(args []string, name string) (*mcpbridge.Config, error) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	path := flags.String("config", "", "bridge configuration")
	if err := flags.Parse(args); err != nil {
		return nil, fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	return mcpbridge.LoadConfig(*path)
}

func serve(args []string, _, _ io.Writer) error {
	cfg, err := load(args, "serve")
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return mcpbridge.Run(ctx, cfg)
}

func check(args []string, stdout, _ io.Writer) error {
	cfg, err := load(args, "check")
	if err != nil {
		return err
	}
	b, err := mcpbridge.New(context.Background(), cfg, nil)
	if err != nil {
		return err
	}
	b.Server()
	return json.NewEncoder(stdout).Encode(map[string]any{"principal": cfg.Principal, "target": cfg.Target, "tools": b.Tools()})
}
