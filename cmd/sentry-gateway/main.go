// Command sentry-gateway runs the capture gateway: it forwards HTTP to a configured
// upstream, records encrypted evidence into its producer spool and enforces
// policies received through the executor boundary. It never opens the platform
// catalog and holds no admin or defender credentials.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os/signal"
	"syscall"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/observeprivacy"
)

func main() {
	cli.Main("sentry-gateway", []cli.Command{
		{Name: "serve", Summary: "run the capture gateway", Run: serve},
		{Name: "check-config", Summary: "validate a gateway configuration file", Run: checkConfig},
	})
}

func serve(args []string, _, stderr io.Writer) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	path := flags.String("config", "", "gateway configuration file")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	cfg, err := gateway.LoadConfig(*path)
	if err != nil {
		return err
	}
	if cfg.Activation == gateway.ActivationObserving {
		if err := observeprivacy.DisableCoreDump(); err != nil {
			return err
		}
		fmt.Fprintln(stderr, "observing: core dumps disabled")
		// The standard upstream transport can log unsolicited response
		// bytes to the process-wide logger while a pooled socket is idle.
		// The gateway owns this process; its structured startup and report
		// diagnostics use a separate logger.
		log.SetOutput(io.Discard)
	}
	g, err := gateway.Open(cfg, gateway.Options{})
	if err != nil {
		return err
	}
	defer g.Close()
	listeners, err := g.Listen()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	serveErr := g.Serve(ctx, listeners...)
	if cfg.Activation == gateway.ActivationObserving {
		return errors.Join(serveErr, g.Close())
	}
	return serveErr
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
