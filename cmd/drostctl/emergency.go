package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/localctl"
)

const emergencyUsage = `usage: drostctl emergency <command> [flags]

Operator emergency restoration through the independent front door. These
commands need the operator restoration key, not a platform credential, and
work while the gateway or the platform is down. Traffic on the restoration
path is not captured or enforced by Sentry; the front door records it as
coverage loss. Nothing activates the path automatically.

With -profile CUSTOMER-PROFILE the front door URL, its receipt key, the
reviewed certificate and the verification request come from the
installation; the operator supplies -key and -reason.

commands:
  keygen    create the operator restoration key: -key FILE (owner-only) -public FILE
  status    front door status: -frontdoor http://127.0.0.1:PORT [-probe]
  activate  open the restoration path: -frontdoor URL -key FILE -cert FILE -reason TEXT
            [-duration 600] [-pending FILE] [-verify-url https://host/path -verify-addr HOST:PORT -verify-ca FILE]
            the activation binds the front door's installation, target, destination, its declared
            client authentication and the reviewed certificate FILE; an interrupted command is
            completed by running it again (the signed activation is kept in -pending until confirmed)
  end       retire the open restoration and verify the closure receipt:
            -frontdoor URL -key FILE [-frontdoor-key FILE] [-pending FILE]
            with -profile, then check the return to Sentry (a request through the client path becomes
            evidence) and reconcile the front door audit into the platform
  audit     print the front door's coverage-loss audit log after verifying its signatures and chain:
            -frontdoor URL -frontdoor-key FILE [-after N]
  reconcile import the front door's audit log into the platform, which verifies it against the
            front door key recorded at installation (-profile; needs the platform)
`

func emergencyCmd(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" {
		fmt.Fprint(stderr, emergencyUsage)
		return cli.ErrUsage
	}
	sub := args[0]
	flags := flag.NewFlagSet("emergency "+sub, flag.ContinueOnError)
	flags.SetOutput(stderr)
	keyFile := flags.String("key", "", "operator restoration key file")
	publicFile := flags.String("public", "", "write the operator public key here (keygen)")
	fdURL := flags.String("frontdoor", "", "front door control URL (host loopback)")
	fdKeyFile := flags.String("frontdoor-key", "", "the front door's receipt public key, recorded at installation")
	certFile := flags.String("cert", "", "the reviewed certificate the restoration path must present (activate)")
	reason := flags.String("reason", "", "audited reason (activate)")
	duration := flags.Int("duration", 600, "seconds, 60 to 14400 (activate)")
	pending := flags.String("pending", "", "pending token file (default: next to -key)")
	probe := flags.Bool("probe", false, "also check the restoration destination (status)")
	verifyURL := flags.String("verify-url", "", "request this https URL through the front door after activating")
	verifyAddr := flags.String("verify-addr", "", "the front door's client address for -verify-url")
	verifyCA := flags.String("verify-ca", "", "CA file for -verify-url")
	after := flags.Uint64("after", 0, "audit entries after this sequence number (audit)")
	verifyCert := flags.String("verify-cert", "", "client certificate for -verify-url when the application requires one")
	verifyKey := flags.String("verify-key", "", "key of -verify-cert")
	profilePath := flags.String("profile", "", "customer profile: take the front door, keys, certificate and verification from the installation")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	var profile *localctl.Profile
	if *profilePath != "" {
		p, err := localctl.LoadProfile(*profilePath)
		if err != nil {
			return err
		}
		in, err := p.EmergencyInputs()
		if err != nil {
			return err
		}
		profile = p
		for _, f := range []struct {
			dst *string
			val string
		}{{fdURL, in.FrontDoorURL}, {fdKeyFile, in.FrontDoorKeyFile}, {certFile, in.CertFile}, {verifyURL, in.VerifyURL}, {verifyAddr, in.VerifyAddr},
			{verifyCA, in.VerifyCA}, {verifyCert, in.VerifyClientCert}, {verifyKey, in.VerifyClientKey}} {
			if *f.dst == "" {
				*f.dst = f.val
			}
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if sub == "keygen" {
		if *keyFile == "" || *publicFile == "" {
			return fmt.Errorf("%w: keygen needs -key and -public", cli.ErrUsage)
		}
		s, err := emergency.GenerateKey(emergency.RoleOperator, *keyFile)
		if err != nil {
			return err
		}
		data, _ := json.MarshalIndent(s.Public(), "", "  ")
		if err := os.WriteFile(*publicFile, append(data, '\n'), 0o644); err != nil {
			return err
		}
		return enc.Encode(map[string]string{"key_id": s.KeyID, "key_file": *keyFile, "public_file": *publicFile})
	}
	if sub == "reconcile" {
		if profile == nil {
			return fmt.Errorf("%w: reconcile needs -profile", cli.ErrUsage)
		}
		res, err := localctl.ReconcileFrontDoor(ctx, profile)
		if res != nil {
			enc.Encode(res)
		}
		return err
	}
	if *fdURL == "" {
		return fmt.Errorf("%w: -frontdoor is required", cli.ErrUsage)
	}
	client, err := emergency.NewClient(*fdURL)
	if err != nil {
		return err
	}
	var fdKey *emergency.PublicKey
	if *fdKeyFile != "" {
		k, err := emergency.LoadPublicKey(*fdKeyFile)
		if err != nil {
			return err
		}
		fdKey = &k
	}
	signer := func() (*emergency.Signer, error) {
		if *keyFile == "" {
			return nil, fmt.Errorf("%w: -key is required", cli.ErrUsage)
		}
		return emergency.LoadKey(emergency.RoleOperator, *keyFile)
	}
	pendingFile := func(kind string) string {
		if *pending != "" {
			return *pending
		}
		return *keyFile + "." + kind + ".pending"
	}
	switch sub {
	case "status":
		st, err := client.Status(ctx, *probe)
		if err != nil {
			return err
		}
		return enc.Encode(st)
	case "activate":
		s, err := signer()
		if err != nil {
			return err
		}
		if *certFile == "" || *reason == "" {
			return fmt.Errorf("%w: activate needs -cert and -reason", cli.ErrUsage)
		}
		res, err := emergency.Activate(ctx, client, emergency.ActivateOptions{Signer: s, CertFile: *certFile, Reason: *reason,
			Duration: time.Duration(*duration) * time.Second, PendingFile: pendingFile("activation"),
			VerifyURL: *verifyURL, VerifyAddr: *verifyAddr, VerifyCA: *verifyCA, VerifyClientCert: *verifyCert, VerifyClientKey: *verifyKey})
		if res != nil {
			enc.Encode(res)
		}
		return err
	case "end":
		s, err := signer()
		if err != nil {
			return err
		}
		res, err := emergency.End(ctx, client, emergency.EndOptions{Signer: s, PendingFile: pendingFile("retirement"), FrontDoorKey: fdKey})
		if err != nil {
			return err
		}
		if profile == nil {
			return enc.Encode(res)
		}
		// The deliberate return to Sentry: capture of new traffic, then
		// the platform's record of the restoration.
		ret, err := localctl.ReturnToSentry(ctx, profile)
		enc.Encode(map[string]any{"retirement": res, "return_to_sentry": ret})
		if err != nil {
			return err
		}
		if len(ret.Problems) > 0 {
			return fmt.Errorf("restoration closed; return to Sentry not complete: %s", strings.Join(ret.Problems, "; "))
		}
		return nil
	case "audit":
		if fdKey == nil {
			return fmt.Errorf("%w: audit needs -frontdoor-key (the key recorded at installation, not the one the front door reports)", cli.ErrUsage)
		}
		v, err := emergency.NewVerifier(emergency.RoleFrontDoor, *fdKey)
		if err != nil {
			return err
		}
		var raw [][]byte
		var head uint64
		for {
			lines, h, err := client.Audit(ctx, uint64(len(raw)))
			if err != nil {
				return err
			}
			head = h
			raw = append(raw, lines...)
			if len(lines) == 0 || uint64(len(raw)) >= head {
				break
			}
		}
		entries, err := v.VerifyChain(raw, "")
		if err != nil {
			return fmt.Errorf("audit log does not verify: %w", err)
		}
		var out []emergency.AuditEntry
		for _, e := range entries {
			if e.Seq > *after {
				out = append(out, e)
			}
		}
		return enc.Encode(map[string]any{"verified_entries": len(entries), "head_seq": head, "entries": out})
	}
	fmt.Fprint(stderr, emergencyUsage)
	return fmt.Errorf("%w: unknown emergency command %q", cli.ErrUsage, sub)
}
