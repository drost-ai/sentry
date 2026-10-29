package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/deps"
	"github.com/drost-ai/sentry/internal/localctl"
	"github.com/drost-ai/sentry/internal/release"
)

const depsUsage = `usage: drostctl deps <command> [flags]

Third-party components a customer installation runs (docs/dependencies.md,
"Runtime components"): pinned by digest in a dependency manifest, acquired
from their upstream origin or from a cache the customer made from it, and
accepted only when the image configuration (and, for a cached archive,
every layer) matches the pin. Nothing is ever fetched by tag.

The manifest is the release's copy (-release DIR -trust-policy FILE, or
-profile CUSTOMER-PROFILE), else the one built into drostctl.

commands:
  list    print the dependency manifest
  fetch   -out DIR [-component postgresql] [-arch amd64,arm64]: pull each pinned image by
          digest, verify it and archive it into DIR with an index (a cache to carry to an
          offline host); the cached copy is the customer's acquisition from upstream
  verify  -cache DIR: verify every cached archive against the manifest, without Docker
  load    -cache DIR [-component postgresql] [-arch ARCH]: verify, then load into the engine
  status  -profile P: the components the installation requires and whether the engine holds them
`

func depsCmd(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" {
		fmt.Fprint(stderr, depsUsage)
		return cli.ErrUsage
	}
	sub := args[0]
	flags := flag.NewFlagSet("deps "+sub, flag.ContinueOnError)
	flags.SetOutput(stderr)
	profilePath := flags.String("profile", "", "customer profile")
	releaseDir := flags.String("release", "", "release directory")
	policyFile := flags.String("trust-policy", "", "trust policy for -release")
	out := flags.String("out", "", "cache directory to write (fetch)")
	cache := flags.String("cache", "", "cache directory (verify, load)")
	component := flags.String("component", "postgresql", "components, comma separated")
	arch := flags.String("arch", "amd64,arm64", "architectures, comma separated")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	ctx := context.Background()
	var profile *localctl.Profile
	if *profilePath != "" {
		p, err := localctl.LoadProfile(*profilePath)
		if err != nil {
			return err
		}
		if p.Customer == nil {
			return fmt.Errorf("%s is not a customer profile", *profilePath)
		}
		profile = p
	}
	m, source, err := depsManifest(profile, *releaseDir, *policyFile)
	if err != nil {
		return err
	}
	split := func(s string) []string {
		var out []string
		for _, v := range strings.Split(s, ",") {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	switch sub {
	case "list":
		return enc.Encode(map[string]any{"source": source, "manifest": m})
	case "fetch":
		if *out == "" {
			return fmt.Errorf("%w: fetch needs -out DIR", cli.ErrUsage)
		}
		idx, err := deps.Fetch(ctx, m, split(*component), split(*arch), *out, stderr)
		if err != nil {
			return err
		}
		return enc.Encode(map[string]any{"source": source, "cache": *out, "index": idx})
	case "verify":
		if *cache == "" {
			return fmt.Errorf("%w: verify needs -cache DIR", cli.ErrUsage)
		}
		checks, err := deps.VerifyCache(m, *cache)
		enc.Encode(map[string]any{"source": source, "cache": *cache, "archives": checks})
		return err
	case "load":
		if *cache == "" {
			return fmt.Errorf("%w: load needs -cache DIR", cli.ErrUsage)
		}
		var done []string
		for _, name := range split(*component) {
			for _, a := range split(*arch) {
				c, p, err := m.Find(name, a)
				if err != nil {
					return err
				}
				if err := deps.LoadCached(ctx, c, p, *cache, stderr); err != nil {
					return err
				}
				done = append(done, c.LocalReference(p))
			}
		}
		return enc.Encode(map[string]any{"source": source, "loaded_and_verified": done})
	case "status":
		if profile == nil {
			return fmt.Errorf("%w: status needs -profile", cli.ErrUsage)
		}
		st, err := profile.DependencyStatus(ctx)
		if st != nil {
			enc.Encode(st)
		}
		return err
	}
	fmt.Fprint(stderr, depsUsage)
	return fmt.Errorf("%w: unknown deps command %q", cli.ErrUsage, sub)
}

// depsManifest selects the dependency manifest: the installation's, a
// verified release's, or the built-in one.
func depsManifest(p *localctl.Profile, dir, policyFile string) (*deps.Manifest, string, error) {
	if p != nil {
		return p.DependencyManifest()
	}
	if dir == "" {
		m, err := deps.Decode(deps.Builtin())
		return m, "drostctl built-in", err
	}
	if policyFile == "" {
		return nil, "", fmt.Errorf("%w: -release needs -trust-policy (the release is verified before its manifest is used)", cli.ErrUsage)
	}
	pb, err := os.ReadFile(policyFile)
	if err != nil {
		return nil, "", err
	}
	policy, err := release.DecodeTrustPolicy(pb)
	if err != nil {
		return nil, "", err
	}
	mb, err := os.ReadFile(filepath.Join(dir, release.ManifestFile))
	if err != nil {
		return nil, "", err
	}
	sig, err := os.ReadFile(filepath.Join(dir, release.SignatureFile))
	if err != nil {
		return nil, "", err
	}
	v, err := release.VerifyManifest(mb, sig, policy)
	if err != nil {
		return nil, "", err
	}
	doc, ok := v.Manifest.Document("runtime-dependencies")
	if !ok {
		m, err := deps.Decode(deps.Builtin())
		return m, "drostctl built-in (release " + v.Manifest.Version + " carries no dependency manifest)", err
	}
	data, err := os.ReadFile(filepath.Join(dir, doc.File))
	if err != nil {
		return nil, "", err
	}
	if release.SHA256Hex(data) != doc.SHA256 {
		return nil, "", fmt.Errorf("%s does not match the signed release manifest", doc.File)
	}
	m, err := deps.Decode(data)
	return m, "release " + v.Manifest.Version, err
}
