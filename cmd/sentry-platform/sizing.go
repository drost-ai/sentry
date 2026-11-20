package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/platform/sizing"
)

func sizingCollect(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("sizing-collect", flag.ContinueOnError)
	flags.SetOutput(stderr)
	planPath := flags.String("plan", "", "collection plan JSON")
	dir := flags.String("state-dir", "", "private aggregate store directory")
	interval := flags.Duration("interval", 0, "repeat collection at this interval (zero collects once; at most one hour)")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *planPath == "" || *dir == "" || *interval < 0 || *interval > time.Hour || flags.NArg() != 0 {
		return fmt.Errorf("%w: sizing-collect requires -plan and -state-dir", cli.ErrUsage)
	}
	p, err := sizing.LoadPlan(*planPath)
	if err != nil {
		return err
	}
	if err := cli.DisableCoreDump(); err != nil {
		return err
	}
	fmt.Fprintln(stderr, "observing: core dumps disabled")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	encoder := json.NewEncoder(stdout)
	for {
		result, collectErr := sizing.Collect(ctx, *dir, p, time.Now())
		if err := encoder.Encode(result); err != nil {
			return err
		}
		if *interval == 0 {
			return collectErr
		}
		if ctx.Err() != nil {
			return nil
		}
		if collectErr != nil {
			fmt.Fprintln(stderr, collectErr)
		}
		timer := time.NewTimer(*interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func sizingReport(args []string, stdout, stderr io.Writer) error {
	return sizingReportWithInput(args, os.Stdin, stdout, stderr)
}

func sizingReportWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("sizing-report", flag.ContinueOnError)
	flags.SetOutput(stderr)
	planPath := flags.String("plan", "", "collection plan JSON")
	reviewPath := flags.String("review", "", "representative days and sizing assumptions JSON")
	inventoryPath := flags.String("storage-inventory", "", "storage inventory JSON for the reference device calculation")
	dir := flags.String("state-dir", "", "private aggregate store directory")
	requestStdin := flags.Bool("request-stdin", false, "read one installer sizing report request from standard input")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *dir == "" || flags.NArg() != 0 {
		return fmt.Errorf("%w: sizing-report requires -state-dir", cli.ErrUsage)
	}
	if *requestStdin {
		if *planPath != "" || *reviewPath != "" || *inventoryPath != "" {
			return fmt.Errorf("%w: -request-stdin takes all sizing documents from standard input", cli.ErrUsage)
		}
		if err := cli.DisableCoreDump(); err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		result, err := sizing.BuildReportRequest(ctx, *dir, stdin)
		if err != nil {
			return err
		}
		return writeJSON(stdout, result)
	}
	if *planPath == "" || *reviewPath == "" {
		return fmt.Errorf("%w: sizing-report requires -plan and -review", cli.ErrUsage)
	}
	p, err := sizing.LoadPlan(*planPath)
	if err != nil {
		return err
	}
	r, err := sizing.LoadReview(*reviewPath, p)
	if err != nil {
		return err
	}
	if err := cli.DisableCoreDump(); err != nil {
		return err
	}
	fmt.Fprintln(stderr, "observing: core dumps disabled")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	inventory, err := sizing.LoadStorageInventory(*inventoryPath, p)
	if err != nil {
		return err
	}
	result, err := sizing.BuildReport(ctx, *dir, p, r, time.Now(), inventory)
	if err != nil {
		return err
	}
	return writeJSON(stdout, result)
}
