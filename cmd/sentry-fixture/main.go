// Command sentry-fixture runs the harmless synthetic upstream application used
// by local demos and tests. It holds no Sentry state or keys.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/fixture"
)

func main() {
	cli.Main("sentry-fixture", []cli.Command{
		{Name: "serve", Summary: "serve the synthetic application and its introspection endpoint", Run: serve},
		{Name: "proxy-v2-sender", Summary: "relay connections to a gateway with a PROXY v2 header naming each client (simulation of a PROXY-v2 load balancer)", Run: proxySender},
		{Name: "l7-proxy", Summary: "reverse-proxy to a gateway, appending the client to one X-Forwarded-For line with an origin token (simulation of an authenticated L7 proxy)", Run: l7Proxy},
		{Name: "client", Summary: "send marked requests to a URL and print the outcomes as JSON (two-source fixture clients)", Run: client},
		{Name: "s3kms", Summary: "TEST-ONLY S3 and KMS protocol fixture (SigV4, versions, multipart, conditional writes, faults); not AWS and not a storage product", Run: s3kms},
	})
}

// runUntilSignal blocks until SIGINT or SIGTERM.
func runUntilSignal() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
}

func proxySender(args []string, stdout, _ io.Writer) error {
	flags := flag.NewFlagSet("proxy-v2-sender", flag.ContinueOnError)
	listen := flags.String("listen", "127.0.0.1:18090", "listen address")
	to := flags.String("to", "", "gateway PROXY v2 listener address")
	if err := flags.Parse(args); err != nil || *to == "" {
		return fmt.Errorf("%w: -to is required", cli.ErrUsage)
	}
	s, err := fixture.NewProxyV2Sender(*listen, *to)
	if err != nil {
		return err
	}
	defer s.Close()
	fmt.Fprintf(stdout, "PROXY v2 sender (simulation) listening on %s, relaying to %s\n", s.Addr(), *to)
	runUntilSignal()
	return nil
}

func l7Proxy(args []string, stdout, _ io.Writer) error {
	flags := flag.NewFlagSet("l7-proxy", flag.ContinueOnError)
	listen := flags.String("listen", "127.0.0.1:18091", "listen address")
	to := flags.String("to", "", "gateway L7 listener URL (http://host:port)")
	tokenFile := flags.String("origin-token-file", "", "file holding the origin token the gateway expects")
	if err := flags.Parse(args); err != nil || *to == "" || *tokenFile == "" {
		return fmt.Errorf("%w: -to and -origin-token-file are required", cli.ErrUsage)
	}
	token, err := os.ReadFile(*tokenFile)
	if err != nil {
		return err
	}
	p, err := fixture.NewL7Proxy(*listen, *to, strings.TrimSpace(string(token)), nil)
	if err != nil {
		return err
	}
	defer p.Close()
	fmt.Fprintf(stdout, "L7 proxy (simulation) listening on %s, forwarding to %s\n", p.Addr(), *to)
	runUntilSignal()
	return nil
}

func client(args []string, stdout, _ io.Writer) error {
	flags := flag.NewFlagSet("client", flag.ContinueOnError)
	target := flags.String("url", "", "URL to request")
	caFile := flags.String("ca", "", "CA certificate file for an https URL")
	marker := flags.String("marker", "", "X-Fixture-Marker value")
	count := flags.Int("count", 1, "requests to send")
	if err := flags.Parse(args); err != nil || *target == "" || *count < 1 || *count > 100 {
		return fmt.Errorf("%w: -url is required and -count must be 1-100", cli.ErrUsage)
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, ForceAttemptHTTP2: true}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			return fmt.Errorf("-ca %s holds no usable certificate", *caFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	c := &http.Client{Transport: tr, Timeout: 20 * time.Second}
	type outcome struct {
		Status    int    `json:"status"`
		Proto     string `json:"proto,omitempty"`
		RequestID string `json:"sentry_request_id,omitempty"`
		Error     string `json:"error,omitempty"`
	}
	var out []outcome
	for i := 0; i < *count; i++ {
		req, _ := http.NewRequest("GET", *target, nil)
		if *marker != "" {
			req.Header.Set("X-Fixture-Marker", *marker)
		}
		resp, err := c.Do(req)
		if err != nil {
			out = append(out, outcome{Error: err.Error()})
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		out = append(out, outcome{Status: resp.StatusCode, Proto: resp.Proto, RequestID: resp.Header.Get("Sentry-Request-Id")})
	}
	return json.NewEncoder(stdout).Encode(out)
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

func s3kms(args []string, stdout, _ io.Writer) error {
	flags := flag.NewFlagSet("s3kms", flag.ContinueOnError)
	listen := flags.String("listen", "127.0.0.1:18300", "listen address (loopback unless allow-non-loopback)")
	cfgPath := flags.String("config", "", "fixture configuration (drost.sentry.s3kms-fixture.v1)")
	nonLoopback := flags.Bool("allow-non-loopback", false, "allow a non-loopback listen address (isolated container networks only)")
	if err := flags.Parse(args); err != nil || *cfgPath == "" {
		return fmt.Errorf("%w: -config is required", cli.ErrUsage)
	}
	data, err := os.ReadFile(*cfgPath)
	if err != nil {
		return err
	}
	var cfg fixture.ObjectStoreConfig
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return fmt.Errorf("fixture config: %w", err)
	}
	if !*nonLoopback {
		host, _, err := net.SplitHostPort(*listen)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			return errors.New("s3kms listens on loopback unless -allow-non-loopback is set")
		}
	}
	store, err := fixture.NewObjectStore(cfg)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "TEST-ONLY S3/KMS protocol fixture listening on %s (not AWS; not a storage product)\n", ln.Addr())
	go store.Serve(ln)
	runUntilSignal()
	return ln.Close()
}
