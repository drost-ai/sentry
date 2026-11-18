// Command sentry-platform runs the Sentry state owner: encrypted evidence store,
// catalog, deterministic detection, public API and action authorization.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/platform"
)

func main() {
	cli.Main("sentry-platform", []cli.Command{
		{Name: "serve", Summary: "run the platform API and background services", Run: serve},
		{Name: "check-config", Summary: "validate a platform configuration file", Run: checkConfig},
		{Name: "sizing-collect", Summary: "collect private observation minute reports into a separate sizing store", Run: sizingCollect},
		{Name: "sizing-report", Summary: "report representative coverage and the reviewed reference sizing comparison", Run: sizingReport},
		{Name: "recover-admin", Summary: "replace the admin credential (platform must be stopped)", Run: recoverAdmin},
		{Name: "inspect-catalog", Summary: "inspect PostgreSQL migration and ownership state without acquiring ownership or changing data", Run: inspectCatalog},
		{Name: "migrate-catalog", Summary: "create or upgrade the PostgreSQL catalog schema as the schema owner", Run: migrateCatalog},
		{Name: "migrate-plan", Summary: "plan a copy migration of a stopped bbolt platform into a separate PostgreSQL destination", Run: migratePlan},
		{Name: "migrate-apply", Summary: "apply a migration plan (the source is never modified)", Run: migrateApply},
		{Name: "restore", Summary: "restore a backup into new, empty state and fence it", Run: restore},
		{Name: "init-archive-keys", Summary: "create the local archive and preservation key rings the configuration names (existing rings are kept)", Run: initArchiveKeys},
		{Name: "preflight-archive", Summary: "check archive/key dependencies without opening the catalog", Run: preflightArchiveOnly},
		{Name: "preflight", Summary: "check the catalog, archive bucket and key providers of a stopped installation (writes nothing)", Run: preflight},
		{Name: "archive-copy-inspect", Summary: "inspect a protected copy's exact retry preconditions (platform must be stopped)", Run: archiveCopyInspect},
		{Name: "archive-copy-retry", Summary: "authorize one bounded protected-copy retry budget from a reviewed request (platform must be stopped)", Run: archiveCopyRetry},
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
	// An opt-in diagnostic capture (SENTRY_PROFILE_DIR; KS-19 Q-01 P1):
	// refused before anything starts when its settings are out of bounds.
	capture, err := platform.ProfileCaptureFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	p, err := platform.Open(cfg, nil)
	if err != nil {
		return err
	}
	defer p.Close()
	if capture != nil {
		p.AddBackground(func(ctx context.Context) {
			if err := p.RunProfileCapture(ctx, capture); err != nil {
				p.Log.Error("profile capture failed", "err", err)
			}
		})
	}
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

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func migratePlan(args []string, stdout, _ io.Writer) error {
	flags := flag.NewFlagSet("migrate-plan", flag.ContinueOnError)
	src := flags.String("config", "", "source platform configuration (bbolt catalog; the platform must be stopped)")
	dst := flags.String("to", "", "destination platform configuration (postgresql catalog, separate state directory)")
	out := flags.String("out", "", "plan file to write")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *src == "" || *dst == "" || *out == "" {
		return fmt.Errorf("%w: -config, -to and -out are required", cli.ErrUsage)
	}
	plan, err := platform.PlanMigration(context.Background(), *src, *dst)
	if err != nil {
		return err
	}
	if err := migrate.WritePlan(*out, plan); err != nil {
		return err
	}
	if err := writeJSON(stdout, plan); err != nil {
		return err
	}
	if plan.State != "applicable" {
		return fmt.Errorf("the migration plan was refused")
	}
	return nil
}

func migrateApply(args []string, stdout, _ io.Writer) error {
	flags := flag.NewFlagSet("migrate-apply", flag.ContinueOnError)
	planPath := flags.String("plan", "", "migration plan file")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *planPath == "" {
		return fmt.Errorf("%w: -plan is required", cli.ErrUsage)
	}
	rep, err := platform.ApplyMigration(context.Background(), *planPath)
	if werr := writeJSON(stdout, rep); werr != nil && err == nil {
		err = werr
	}
	return err
}

func restore(args []string, stdout, _ io.Writer) error {
	flags, path, _ := configFlag("restore", args)
	backup := flags.String("backup", "", "backup directory (with manifest.json)")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *path == "" || *backup == "" {
		return fmt.Errorf("%w: -config and -backup are required", cli.ErrUsage)
	}
	rep, err := platform.Restore(context.Background(), *backup, *path)
	if werr := writeJSON(stdout, rep); werr != nil && err == nil {
		err = werr
	}
	return err
}

func initArchiveKeys(args []string, stdout, _ io.Writer) error {
	flags, path, _ := configFlag("init-archive-keys", args)
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	cfg, err := platform.LoadConfig(*path)
	if err != nil {
		return err
	}
	refs, err := platform.InitArchiveKeys(cfg)
	if err != nil {
		return err
	}
	if len(refs) == 0 {
		refs = []string{"no local key rings configured"}
	}
	_, err = fmt.Fprintln(stdout, strings.Join(refs, "; "))
	return err
}

func preflight(args []string, stdout, _ io.Writer) error {
	flags, path, _ := configFlag("preflight", args)
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	cfg, err := platform.LoadConfig(*path)
	if err != nil {
		return err
	}
	rep := platform.Preflight(cfg)
	if err := writeJSON(stdout, rep); err != nil {
		return err
	}
	return rep.Err()
}

func archiveCopyInspect(args []string, stdout, _ io.Writer) error {
	flags, path, _ := configFlag("archive-copy-inspect", args)
	id := flags.String("evidence", "", "protected evidence ID")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *path == "" || *id == "" || flags.NArg() != 0 {
		return fmt.Errorf("%w: -config and -evidence are required", cli.ErrUsage)
	}
	cfg, err := platform.LoadConfig(*path)
	if err != nil {
		return err
	}
	req, err := platform.InspectProtectedCopy(cfg, *id)
	if err != nil {
		return err
	}
	return writeJSON(stdout, req)
}

func archiveCopyRetry(args []string, stdout, _ io.Writer) error {
	flags, path, _ := configFlag("archive-copy-retry", args)
	request := flags.String("request", "", "reviewed JSON request from archive-copy-inspect, with a reason")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *path == "" || *request == "" || flags.NArg() != 0 {
		return fmt.Errorf("%w: -config and -request are required", cli.ErrUsage)
	}
	f, err := os.Open(*request)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (16<<10)+1))
	if err != nil {
		return err
	}
	if len(raw) > 16<<10 {
		return fmt.Errorf("protected-copy retry request exceeds 16 KiB")
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	var req archive.ProtectedCopyRetry
	if err := d.Decode(&req); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return fmt.Errorf("request must contain one JSON object")
	}
	if err := req.Validate(); err != nil {
		return err
	}
	cfg, err := platform.LoadConfig(*path)
	if err != nil {
		return err
	}
	rep, err := platform.RetryProtectedCopy(cfg, req)
	if err != nil {
		return err
	}
	return writeJSON(stdout, rep)
}

func inspectCatalog(args []string, stdout, _ io.Writer) error {
	flags, path, _ := configFlag("inspect-catalog", args)
	owner := flags.String("owner-dsn-file", "", "owner-only schema-owner connection file")
	role := flags.String("runtime-role", "", "runtime role whose surviving sessions are reported")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *owner == "" || *role == "" {
		return fmt.Errorf("%w: -owner-dsn-file and -runtime-role are required", cli.ErrUsage)
	}
	cfg, err := platform.LoadConfig(*path)
	if err != nil {
		return err
	}
	r, err := platform.InspectCatalog(cfg, *owner, *role)
	if err != nil {
		return err
	}
	return writeJSON(stdout, r)
}

func preflightArchiveOnly(args []string, stdout, _ io.Writer) error {
	flags, path, _ := configFlag("preflight-archive", args)
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	cfg, err := platform.LoadConfig(*path)
	if err != nil {
		return err
	}
	r := platform.PreflightArchive(cfg)
	if err := writeJSON(stdout, r); err != nil {
		return err
	}
	return r.Err()
}
