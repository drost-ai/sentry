// Command sentry-gateway runs the capture gateway: it forwards HTTP to a configured
// upstream, records encrypted evidence into its producer spool and enforces
// policies received through the executor boundary. It never opens the platform
// catalog and holds no admin or defender credentials.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os/signal"
	"syscall"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/gateway"
)

func main() {
	cli.Main("sentry-gateway", []cli.Command{
		{Name: "serve", Summary: "run the capture gateway", Run: serve},
		{Name: "check-config", Summary: "validate a gateway configuration file", Run: checkConfig},
	})
}

func serve(args []string, _, _ io.Writer) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	path := flags.String("config", "", "gateway configuration file")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	cfg, err := gateway.LoadConfig(*path)
	if err != nil {
		return err
	}
	g, err := gateway.Open(cfg, gateway.Options{})
	if err != nil {
		return err
	}
	defer g.Close()
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return g.Serve(ctx, ln)
}

func checkConfig(args []string, stdout, _ io.Writer) error {
	flags := flag.NewFlagSet("check-config", flag.ContinueOnError)
	path := flags.String("config", "", "gateway configuration file")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if _, err := gateway.LoadConfig(*path); err != nil {
		return err
	}
	_, err := fmt.Fprintln(stdout, "gateway configuration is valid")
	return err
}
