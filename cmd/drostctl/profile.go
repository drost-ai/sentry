package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/drost-ai/sentry/internal/adapters"
	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/discovery"
	"github.com/drost-ai/sentry/internal/localctl"
)

const profileUsage = `usage: drostctl profile <draft|validate|adapters> [flags]

  draft     draft a customer profile from read-only discovery and your choices:
            -project P [-service S] -installation NAME -owner WHO -hostname HOST
            -release DIR -trust-policy FILE -operator-key FILE
            -tls-source files -tls-cert F -tls-key F -tls-ca F  (or -tls-source local_ca for evaluation)
            -capture-policy availability_preferred|evidence_required
            [-listen 0.0.0.0:443] [-staging-listen 127.0.0.1:18443] [-control-listen 127.0.0.1:19480]
            [-platform-listen 127.0.0.1:19080] [-subnet 10.213.90.0/28] [-client-auth none|request|require -client-ca F]
            [-catalog bbolt|postgresql] [-adapter id@version] [-port N] [-network NAME] [-out profile.json]
            prints where every value came from and what to confirm; refuses unsupported facts
  validate  -profile FILE: check a profile without changing anything
  adapters  list the supported integration adapters of this release
`

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func profileCmd(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, profileUsage)
		return cli.ErrUsage
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	switch args[0] {
	case "adapters":
		all, err := adapters.All()
		if err != nil {
			return err
		}
		return enc.Encode(all)
	case "validate":
		flags := flag.NewFlagSet("profile validate", flag.ContinueOnError)
		flags.SetOutput(stderr)
		path := flags.String("profile", "", "profile file")
		if err := flags.Parse(args[1:]); err != nil {
			return fmt.Errorf("%w: %v", cli.ErrUsage, err)
		}
		p, err := localctl.LoadProfile(*path)
		if err != nil {
			return err
		}
		if err := p.Validate(); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "profile is valid")
		return nil
	case "draft":
	default:
		fmt.Fprint(stderr, profileUsage)
		return cli.ErrUsage
	}
	flags := flag.NewFlagSet("profile draft", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var o localctl.DraftOptions
	var keys stringList
	flags.StringVar(&o.Project, "project", "", "the application's Compose project")
	flags.StringVar(&o.Service, "service", "", "the service to protect (when the project has several)")
	flags.StringVar(&o.Network, "network", "", "the network Sentry joins (when the service has several)")
	flags.IntVar(&o.Port, "port", 0, "the service's HTTP port (when it cannot be discovered)")
	flags.StringVar(&o.Installation, "installation", "", "installation name")
	flags.StringVar(&o.Owner, "owner", "", "who owns this customization")
	flags.StringVar(&o.Hostname, "hostname", "", "the name clients use")
	flags.IntVar(&o.ClientPort, "client-port", 0, "the port in client URLs (default: the listen port)")
	flags.StringVar(&o.Listen, "listen", "0.0.0.0:443", "front door client address after cutover")
	flags.StringVar(&o.StagingListen, "staging-listen", "127.0.0.1:18443", "front door staging address (host loopback)")
	flags.StringVar(&o.ControlListen, "control-listen", "127.0.0.1:19480", "front door control address (host loopback)")
	flags.StringVar(&o.PlatformListen, "platform-listen", "127.0.0.1:19080", "platform API address (host loopback)")
	flags.StringVar(&o.Subnet, "subnet", "10.213.90.0/28", "private subnet of the Sentry edge network")
	flags.StringVar(&o.ReleaseDir, "release", "", "verified release directory")
	flags.StringVar(&o.TrustPolicy, "trust-policy", "", "your trust policy")
	flags.Var(&keys, "operator-key", "operator restoration public key (repeatable)")
	flags.StringVar(&o.TLSSource, "tls-source", "", "files or local_ca (evaluation)")
	flags.StringVar(&o.CertFile, "tls-cert", "", "certificate file")
	flags.StringVar(&o.KeyFile, "tls-key", "", "key file (owner-only)")
	flags.StringVar(&o.CAFile, "tls-ca", "", "issuing CA file")
	flags.StringVar(&o.ClientAuth, "client-auth", "", "none, request or require")
	flags.StringVar(&o.ClientCAFile, "client-ca", "", "client CA file")
	flags.StringVar(&o.MinTLS, "min-tls", "", "1.2 or 1.3")
	http2 := flags.Bool("http2", true, "offer HTTP/2 over TLS")
	flags.StringVar(&o.CapturePolicy, "capture-policy", "", "availability_preferred or evidence_required (required)")
	flags.StringVar(&o.Catalog, "catalog", "", "bbolt (default) or postgresql (run by the installation)")
	flags.StringVar(&o.Adapter, "adapter", "", "adapter id@version (default: matched by image)")
	out := flags.String("out", "", "write the profile here (owner-only)")
	asJSON := flags.Bool("json", false, "print the draft and explanation as JSON")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	o.OperatorKeys, o.HTTP2 = keys, *http2
	rep, err := discovery.Discover(context.Background(), discovery.Options{Project: o.Project, Probe: true})
	if err != nil {
		return err
	}
	d, derr := localctl.DraftCustomerProfile(rep, o)
	if *asJSON {
		enc.Encode(d)
	} else {
		for _, e := range d.Explanations {
			fmt.Fprintf(stdout, "%-32s %-28s %-10s %s\n", e.Field, e.Value, e.Source, e.Why)
		}
		for _, c := range d.Confirm {
			fmt.Fprintf(stdout, "confirm: %s\n", c)
		}
	}
	if derr != nil {
		return derr
	}
	if *out != "" {
		data, _ := json.MarshalIndent(d.Profile, "", "  ")
		if _, err := os.Stat(*out); err == nil {
			return errors.New(*out + " exists; drostctl never overwrites a profile (it is your customization)")
		}
		if err := os.WriteFile(*out, append(data, '\n'), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "profile written to %s; review it, then: drostctl install plan -profile %s\n", *out, *out)
	}
	return nil
}
