// Command sentry-fixture runs the harmless synthetic upstream application used
// by local demos and tests. It holds no Sentry state or keys.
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
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/fixture"
)

func main() {
	cli.Main("sentry-fixture", []cli.Command{{Name: "serve", Summary: "serve the synthetic application and its introspection endpoint", Run: serve}})
}

func serve(args []string, stdout, _ io.Writer) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := flags.String("listen", "127.0.0.1:18081", "application listen address")
	introspect := flags.String("introspection-listen", "127.0.0.1:18082", "introspection listen address (reports received requests)")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	app := fixture.New()
	appLn, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	inLn, err := net.Listen("tcp", *introspect)
	if err != nil {
		appLn.Close()
		return err
	}
	appSrv := &http.Server{Handler: app.Handler(), ReadHeaderTimeout: 10 * time.Second}
	inSrv := &http.Server{Handler: app.IntrospectionHandler(), ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 2)
	go func() { errCh <- appSrv.Serve(appLn) }()
	go func() { errCh <- inSrv.Serve(inLn) }()
	fmt.Fprintf(stdout, "fixture listening on %s (introspection %s)\n", appLn.Addr(), inLn.Addr())
	select {
	case <-ctx.Done():
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	appSrv.Shutdown(shutdown)
	inSrv.Shutdown(shutdown)
	return nil
}
