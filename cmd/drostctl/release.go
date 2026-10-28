package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/release"
)

const releaseUsage = `usage: drostctl release <verify|load> -dir RELEASE_DIR -policy TRUST_POLICY [-arch amd64|arm64|all]

  verify  check the release manifest signature against the trust policy (a
          publisher key and allowed artifact classes you obtained separately
          from the download), then every artifact and document digest; prints
          a JSON report. -arch all checks both architectures.
  load    verify, then load the OCI images for the Docker engine's
          architecture and confirm the loaded image identities.

Nothing from a release is executed or loaded before its manifest verifies.
A local-test or customer-built release is an evaluation artifact, not an
official Drost release; the report says which.
`

func releaseCmd(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || (args[0] != "verify" && args[0] != "load") {
		fmt.Fprint(stderr, releaseUsage)
		return cli.ErrUsage
	}
	flags := flag.NewFlagSet("release "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("dir", "", "release directory")
	policyFile := flags.String("policy", "", "trust policy file")
	arch := flags.String("arch", "", "architecture (default: the Docker engine's)")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *dir == "" || *policyFile == "" {
		return fmt.Errorf("%w: -dir and -policy are required", cli.ErrUsage)
	}
	data, err := os.ReadFile(*policyFile)
	if err != nil {
		return err
	}
	policy, err := release.DecodeTrustPolicy(data)
	if err != nil {
		return err
	}
	a := *arch
	if a == "" {
		if a, err = engineArch(); err != nil {
			return err
		}
	}
	if a == "all" {
		a = ""
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	ctx := context.Background()
	if args[0] == "verify" {
		_, rep, err := release.VerifyDir(*dir, a, policy)
		if rep != nil {
			enc.Encode(rep)
		}
		return err
	}
	if a == "" {
		return fmt.Errorf("%w: load needs one architecture", cli.ErrUsage)
	}
	rep, loaded, err := release.LoadImages(ctx, *dir, a, policy)
	if rep != nil {
		enc.Encode(map[string]any{"release": rep, "images": loaded})
	}
	return err
}

// engineArch is the Docker engine's architecture (the images that run).
func engineArch() (string, error) {
	out, err := exec.Command("docker", "version", "--format", "{{.Server.Arch}}").Output()
	if err != nil {
		return "", errors.New("cannot read the Docker engine architecture; pass -arch")
	}
	return strings.TrimSpace(string(out)), nil
}
