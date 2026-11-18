// Command sentry-restoration runs the pre-staged TLS restoration path of a
// customer Compose installation: TLS with the operator's certificate and
// client-certificate rules, forwarding to the same application. It links no
// gateway, platform or catalog code; the front door sends clients here only
// under an operator activation, and Sentry neither captures nor enforces
// what it carries.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os/signal"
	"syscall"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/observeprivacy"
	"github.com/drost-ai/sentry/internal/restorepath"
)

func main() {
	cli.Main("sentry-restoration", []cli.Command{
		{Name: "serve", Summary: "run the restoration path", Run: serve},
		{Name: "check-config", Summary: "validate a restoration path configuration file", Run: checkConfig},
		cli.HealthCommand("http://127.0.0.1:9481/healthz"),
	})
}

func load(args []string, name string) (*restorepath.Config, error) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	path := flags.String("config", "", "restoration path configuration file")
	if err := flags.Parse(args); err != nil {
		return nil, fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	return restorepath.LoadConfig(*path)
}

func serve(args []string, _, stderr io.Writer) error {
	cfg, err := load(args, "serve")
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	if cfg.Activation == restorepath.ActivationObserving {
		if err := observeprivacy.DisableCoreDump(); err != nil {
			return err
		}
		logger.Info("observing: core dumps disabled")
		// The transport logger may include peer data outside the
		// structured restoration lifecycle diagnostics.
		log.SetOutput(io.Discard)
	}
	s, err := restorepath.New(cfg, logger)
	if err != nil {
		return err
	}
	if err := s.Start(); err != nil {
		return err
	}
	logger.Info("restoration path ready; it carries traffic only when the front door is activated", "installation", cfg.Installation, "target", cfg.Target)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return s.Close()
}

func checkConfig(args []string, stdout, _ io.Writer) error {
	if _, err := load(args, "check-config"); err != nil {
		return err
	}
	_, err := fmt.Fprintln(stdout, "restoration path configuration is valid")
	return err
}
