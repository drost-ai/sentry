// Command sentry-console serves the Drost Sentry operator console: a live
// view of one target and pages for its incidents, controls, evidence, health,
// access and sensors. It holds one reader principal's token, reads only the
// public API with it, and gives the browser bounded views that contain no
// credential. It has no login of its own, so it listens on loopback unless
// told otherwise and is reached through a tunnel.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/console"
	"github.com/drost-ai/sentry/internal/version"
)

func main() {
	cli.Main("sentry-console", []cli.Command{
		{Name: "serve", Summary: "serve the console (-target name, -token-file path or -token-credential name, [-api url] [-listen addr])", Run: serve},
	})
}

// credential is one optional or required token, given as an owner-only file
// or as the name of a systemd credential.
type credential struct {
	file, systemd *string
}

func (c credential) given() bool { return *c.file != "" || *c.systemd != "" }

func (c credential) read() (string, error) {
	if *c.systemd != "" {
		return console.ReadCredential(*c.systemd)
	}
	return apiclient.ReadTokenFile(*c.file)
}

func credentialFlags(flags *flag.FlagSet, prefix, what string) credential {
	return credential{
		file:    flags.String(prefix+"token-file", "", "owner-only file holding "+what),
		systemd: flags.String(prefix+"token-credential", "", "name of a systemd credential (LoadCredential= in the unit) holding "+what),
	}
}

func serve(args []string, _, stderr io.Writer) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	api := flags.String("api", "http://127.0.0.1:18080", "platform API base URL")
	reader := credentialFlags(flags, "", "the token of the reader principal the console reads with")
	admin := credentialFlags(flags, "admin-", "an administrator token, used only to list principals and grants on the access page")
	operator := credentialFlags(flags, "operator-", "the token of a defender principal with action.release_others, which lets the operator release controls")
	target := flags.String("target", "", "target to show")
	listen := flags.String("listen", "127.0.0.1:18090", "address to serve the console on")
	allowRemote := flags.Bool("allow-non-loopback", false, "serve on a non-loopback address although the console has no login")
	hosts := flags.String("allowed-hosts", "", "comma-separated host names, besides loopback, the console answers to")
	reveal := flags.String("reveal", console.RevealIncident, "which request lines to read through the audited raw evidence route: none, flagged (cited by an active incident), incident (every request of a source with an active incident) or all")
	budget := flags.Int("read-budget", 0, "requests read in detail per second; the rest are counted only (0 uses the default)")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *target == "" || (*reader.file == "") == (*reader.systemd == "") {
		return fmt.Errorf("%w: -target and exactly one of -token-file and -token-credential are required", cli.ErrUsage)
	}
	if !console.ValidReveal(*reveal) {
		return fmt.Errorf("%w: -reveal must be none, flagged, incident or all", cli.ErrUsage)
	}
	for _, c := range []credential{admin, operator} {
		if *c.file != "" && *c.systemd != "" {
			return fmt.Errorf("%w: give a token as a file or as a systemd credential, not both", cli.ErrUsage)
		}
	}
	loopback := console.LoopbackAddress(*listen)
	if !loopback && !*allowRemote {
		return fmt.Errorf("%w: %s is not a loopback address; the console has no login, so serving it elsewhere needs -allow-non-loopback", cli.ErrUsage, *listen)
	}
	if !loopback && (admin.given() || operator.given()) {
		return fmt.Errorf("%w: administrator and operator credentials are accepted only when the console listens on loopback, because it has no login", cli.ErrUsage)
	}
	token, err := reader.read()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	state := console.NewState(*target, nil)
	client := apiclient.New(*api, token, nil)
	pages := &console.Pages{API: client, Target: *target, State: state, Version: version.Version}
	for _, extra := range []struct {
		cred credential
		set  func(*apiclient.Client)
		name string
	}{
		{admin, func(c *apiclient.Client) { pages.Admin = c }, "administrator"},
		{operator, func(c *apiclient.Client) { pages.Operator = c }, "operator"},
	} {
		if !extra.cred.given() {
			continue
		}
		token, err := extra.cred.read()
		if err != nil {
			return fmt.Errorf("%s credential: %w", extra.name, err)
		}
		extra.set(apiclient.New(*api, token, nil))
	}
	follower := &console.Follower{API: client, Target: *target, State: state, Reveal: *reveal, ReadBudget: *budget,
		Logf: func(format string, a ...any) { fmt.Fprintf(stderr, format+"\n", a...) }}
	go follower.Run(ctx)

	server := &console.Server{State: state, Pages: pages}
	for _, h := range strings.Split(*hosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			server.AllowedHosts = append(server.AllowedHosts, h)
		}
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	httpServer := &http.Server{Handler: server.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	fmt.Fprintf(stderr, "sentry-console: serving target %s on http://%s (reveal: %s, administrator read: %t, operator release: %t)\n",
		*target, listener.Addr(), *reveal, pages.Admin != nil, pages.Operator != nil)
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		httpServer.Shutdown(shutdown)
		httpServer.Close()
	}()
	if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
