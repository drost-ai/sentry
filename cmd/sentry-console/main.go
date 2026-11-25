// Command sentry-console serves the Drost Sentry operator console: a
// read-only live view of one target. It holds one reader principal's token,
// reads only the public API with it, and gives the browser a bounded view
// that contains no credential. It has no login of its own, so it listens on
// loopback unless told otherwise and is reached through a tunnel.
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
)

func main() {
	cli.Main("sentry-console", []cli.Command{
		{Name: "serve", Summary: "serve the console (-target name, -token-file path or -token-credential name, [-api url] [-listen addr])", Run: serve},
	})
}

func serve(args []string, _, stderr io.Writer) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	api := flags.String("api", "http://127.0.0.1:18080", "platform API base URL")
	tokenFile := flags.String("token-file", "", "owner-only file holding a reader principal's token")
	tokenCredential := flags.String("token-credential", "", "name of a systemd credential holding the token (LoadCredential= in the unit), instead of -token-file")
	target := flags.String("target", "", "target to show")
	listen := flags.String("listen", "127.0.0.1:18090", "address to serve the console on")
	allowRemote := flags.Bool("allow-non-loopback", false, "serve on a non-loopback address although the console has no login")
	hosts := flags.String("allowed-hosts", "", "comma-separated host names, besides loopback, the console answers to")
	reveal := flags.Bool("reveal-flagged", true, "read the request line of flagged requests through the audited raw evidence route when the grant allows it")
	budget := flags.Int("read-budget", 0, "requests read in detail per second; the rest are counted only (0 uses the default)")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	if *target == "" || (*tokenFile == "") == (*tokenCredential == "") {
		return fmt.Errorf("%w: -target and exactly one of -token-file and -token-credential are required", cli.ErrUsage)
	}
	if !console.LoopbackAddress(*listen) && !*allowRemote {
		return fmt.Errorf("%w: %s is not a loopback address; the console has no login, so serving it elsewhere needs -allow-non-loopback", cli.ErrUsage, *listen)
	}
	var token string
	var err error
	if *tokenCredential != "" {
		token, err = console.ReadCredential(*tokenCredential)
	} else {
		token, err = apiclient.ReadTokenFile(*tokenFile)
	}
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	state := console.NewState(*target, nil)
	follower := &console.Follower{API: apiclient.New(*api, token, nil), Target: *target, State: state, RevealFlagged: *reveal, ReadBudget: *budget,
		Logf: func(format string, a ...any) { fmt.Fprintf(stderr, format+"\n", a...) }}
	go follower.Run(ctx)

	server := &console.Server{State: state}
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
	fmt.Fprintf(stderr, "sentry-console: serving target %s on http://%s\n", *target, listener.Addr())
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
