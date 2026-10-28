package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/drost-ai/sentry/internal/cli"
)

// probeCmd is a minimal HTTPS client for qualification client containers:
// it requests -url through -connect (verifying the server for the URL's
// host against -ca) and fails on a 5xx answer or an error.
func probeCmd(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("probe", flag.ContinueOnError)
	flags.SetOutput(stderr)
	target := flags.String("url", "", "https URL")
	connect := flags.String("connect", "", "address to connect to (host:port)")
	caFile := flags.String("ca", "", "CA file")
	count := flags.Int("count", 1, "requests")
	header := flags.String("header", "", "extra header name:value")
	certFile := flags.String("cert", "", "client certificate (an application that requires one)")
	keyFile := flags.String("key", "", "key of -cert")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	req, err := http.NewRequest(http.MethodGet, *target, nil)
	if err != nil || req.URL.Scheme != "https" || *connect == "" {
		return fmt.Errorf("%w: -url https://... and -connect host:port are required", cli.ErrUsage)
	}
	tc := &tls.Config{ServerName: req.URL.Hostname(), MinVersion: tls.VersionTLS12}
	if *caFile != "" {
		data, err := os.ReadFile(*caFile)
		if err != nil {
			return err
		}
		tc.RootCAs = x509.NewCertPool()
		tc.RootCAs.AppendCertsFromPEM(data)
	}
	if *certFile != "" {
		cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			return err
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: tc, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", *connect)
		}}}
	for i := 0; i < *count; i++ {
		r := req.Clone(context.Background())
		if *header != "" {
			if k, v, ok := cut(*header, ':'); ok {
				r.Header.Set(k, v)
			}
		}
		resp, err := client.Do(r)
		if err != nil {
			return err
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		fmt.Fprintf(stdout, "%d %s\n", resp.StatusCode, resp.Proto)
		if resp.StatusCode >= 500 {
			return fmt.Errorf("answered %s", resp.Status)
		}
	}
	return nil
}

func cut(s string, sep byte) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}
