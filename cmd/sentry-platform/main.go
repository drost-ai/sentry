// Command sentry-platform runs the Sentry state owner: encrypted evidence store,
// catalog, deterministic detection, public API and action authorization.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/platform"
)

func main() {
	cli.Main("sentry-platform", []cli.Command{
		{Name: "serve", Summary: "run the platform API and background services", Run: serve},
		{Name: "check-config", Summary: "validate a platform configuration file", Run: checkConfig},
		{Name: "recover-admin", Summary: "replace the admin credential (platform must be stopped)", Run: recoverAdmin},
		{Name: "migrate-catalog", Summary: "create or upgrade the PostgreSQL catalog schema as the schema owner", Run: migrateCatalog},
	})
}

func configFlag(name string, args []string) (*flag.FlagSet, *string, error) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	path := flags.String("config", "", "platform configuration file")
	return flags, path, nil
}

func serve(args []string, _, stderr io.Writer) error {
	flags, path, _ := configFlag("serve", args)
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	cfg, err := platform.LoadConfig(*path)
	if err != nil {
		return err
	}
	p, err := platform.Open(cfg, nil)
	if err != nil {
		return err
	}
	defer p.Close()
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return p.Serve(ctx, ln)
}

func checkConfig(args []string, stdout, _ io.Writer) error {
	flags, path, _ := configFlag("check-config", args)
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if _, err := platform.LoadConfig(*path); err != nil {
		return err
	}
	_, err := fmt.Fprintln(stdout, "platform configuration is valid")
	return err
}

func recoverAdmin(args []string, stdout, _ io.Writer) error {
	flags, path, _ := configFlag("recover-admin", args)
	digest := flags.String("token-sha256-file", "", "file containing the SHA-256 hex digest of the new admin token")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *digest == "" {
		return fmt.Errorf("%w: -token-sha256-file is required", cli.ErrUsage)
	}
	cfg, err := platform.LoadConfig(*path)
	if err != nil {
		return err
	}
	if err := platform.RecoverAdmin(cfg, *digest); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("recover-admin: %w", err)
		}
		return err
	}
	_, err = fmt.Fprintln(stdout, "admin credential replaced; the previous admin token no longer authenticates")
	return err
}

func migrateCatalog(args []string, stdout, _ io.Writer) error {
	flags, path, _ := configFlag("migrate-catalog", args)
	ownerDSN := flags.String("owner-dsn-file", "", "owner-only file with the schema owner's PostgreSQL connection string")
	runtimeRole := flags.String("runtime-role", "", "PostgreSQL role the platform runs as (granted data access only)")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *ownerDSN == "" || *runtimeRole == "" {
		return fmt.Errorf("%w: -owner-dsn-file and -runtime-role are required", cli.ErrUsage)
	}
	cfg, err := platform.LoadConfig(*path)
	if err != nil {
		return err
	}
	rep, err := platform.MigrateCatalog(cfg, *ownerDSN, *runtimeRole)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "catalog schema %s at version %d (applied %v)\n", rep.Schema, rep.To, rep.Applied)
	return err
}
