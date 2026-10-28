package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/supportscan"
)

// supportCmd scans support material (files, directories or .tar.gz
// archives) for the secrets under -seed-dir and for key and token formats.
func supportCmd(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "scan" {
		fmt.Fprint(stderr, "usage: drostctl support scan [-seed-dir STATE/secrets] PATH...\n")
		return cli.ErrUsage
	}
	flags := flag.NewFlagSet("support scan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	seedDir := flags.String("seed-dir", "", "directory of secret files whose values must not appear")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	var seeds []supportscan.Seed
	if *seedDir != "" {
		var err error
		if seeds, err = supportscan.SeedsFromDir(*seedDir); err != nil {
			return err
		}
	}
	findings, err := supportscan.Scan(flags.Args(), seeds)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	enc.Encode(map[string]any{"roots": flags.Args(), "seeds": len(seeds), "findings": findings})
	if len(findings) > 0 {
		return errors.New("secret material found")
	}
	return nil
}
