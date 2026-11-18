// Command sentry-frontdoor runs the reference L4 front door of a customer
// Compose installation: it forwards client connections to the Sentry
// gateway with a PROXY v2 header and, only under an operator-signed
// activation, to the pre-staged restoration path. It parses no HTTP, holds
// no platform credential and keeps its own state and audit log, so it keeps
// working when the platform is down.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os/signal"
	"syscall"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/frontdoor"
	"github.com/drost-ai/sentry/internal/observeprivacy"
)

func main() {
	cli.Main("sentry-frontdoor", []cli.Command{
		{Name: "serve", Summary: "run the front door", Run: serve},
		{Name: "check-config", Summary: "validate a front door configuration file", Run: checkConfig},
		{Name: "public-key", Summary: "print the public half of the front door's receipt key", Run: publicKey},
		cli.HealthCommand("http://127.0.0.1:9480/healthz"),
	})
}

func load(args []string, name string) (*frontdoor.Config, error) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	path := flags.String("config", "", "front door configuration file")
	if err := flags.Parse(args); err != nil {
		return nil, fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	return frontdoor.LoadConfig(*path)
}

func serve(args []string, _, stderr io.Writer) error {
	cfg, err := load(args, "serve")
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	if cfg.Activation == frontdoor.ActivationObserving {
		if err := observeprivacy.DisableCoreDump(); err != nil {
			return err
		}
		log.Info("observing: core dumps disabled")
	}
	s, err := frontdoor.New(cfg, log)
	if err != nil {
		return err
	}
	if err := s.Start(); err != nil {
		return err
	}
	log.Info("front door started", "installation", cfg.Installation, "target", cfg.Target, "receipt_key_id", s.Signer().KeyID)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return s.Close()
}

func checkConfig(args []string, stdout, _ io.Writer) error {
	if _, err := load(args, "check-config"); err != nil {
		return err
	}
	_, err := fmt.Fprintln(stdout, "front door configuration is valid")
	return err
}

func publicKey(args []string, stdout, _ io.Writer) error {
	cfg, err := load(args, "public-key")
	if err != nil {
		return err
	}
	s, err := emergency.LoadKey(emergency.RoleFrontDoor, cfg.Path(cfg.ReceiptKeyFile))
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(s.Public())
}
