// Command sentry-sensor is the Drost Sentry node sensor agent (E05,
// docs/e05-sensor-contract.md section 8). It runs on each node hosting
// protected workloads, outside their containers, and delivers sensor
// records to the platform under per-target sensor credentials.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/sensor/agent"
	"github.com/drost-ai/sentry/internal/sensor/keyinit"
	"github.com/drost-ai/sentry/internal/sensor/kube"
	"github.com/drost-ai/sentry/internal/version"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == keyinit.Argument {
		if err := prepareAuditSpoolKey(os.Args[2:]); err != nil {
			slog.Error("audit spool key preparation failed", "error", err.Error())
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == agent.ProbeArg {
		// The process probe: exists only to be observed.
		return
	}
	configPath := flag.String("config", "/etc/drost-sentry/sensor/agent.json", "agent configuration file")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Get("sentry-sensor").String())
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(*configPath, log); err != nil {
		log.Error("sentry-sensor stopped", "error", err.Error())
		os.Exit(1)
	}
}

func prepareAuditSpoolKey(args []string) error {
	if len(args) != 0 {
		return errors.New("audit spool key preparation takes no arguments")
	}
	if err := cli.DisableCoreDump(); err != nil {
		return err
	}
	return keyinit.Prepare()
}

func run(configPath string, log *slog.Logger) error {
	cfg, err := agent.LoadConfig(configPath)
	if err != nil {
		return err
	}
	observing := cfg.Activation == agent.ActivationObserving
	if observing {
		if err := cli.DisableCoreDump(); err != nil {
			return err
		}
		log.Info("observing: core dumps disabled")
		// The standard HTTP transport can log bytes from an idle peer.
		// Observation diagnostics use the separate structured logger.
		stdlog.SetOutput(io.Discard)
	}
	var kc kube.Config
	if k := cfg.Kubernetes; k != nil {
		kc = kube.Config{Server: k.Server, TokenFile: k.TokenFile, CAFile: k.CAFile}
	} else if kc, err = kube.InCluster(); err != nil {
		return err
	}
	client, err := kube.New(kc)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	a, err := agent.New(ctx, cfg, client, log)
	if err != nil {
		return err
	}
	if observing {
		log.Info("sentry-sensor started", "activation", agent.ActivationObserving, "version", version.Get("sentry-sensor").String())
		return errors.Join(a.Run(ctx), a.Close())
	}
	defer a.Close()
	node, cluster, boot := a.Identity()
	log.Info("sentry-sensor started", "version", version.Get("sentry-sensor").String(), "node", cfg.NodeName, "node_uid", node, "cluster", cluster, "boot_id", boot)
	return a.Run(ctx)
}
