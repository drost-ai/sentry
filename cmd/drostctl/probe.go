package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/cli"
)

// probeCmd is a minimal HTTPS client for qualification client containers:
// it requests -url through -connect (verifying the server for the URL's
// host against -ca) and fails on a 5xx answer or an error. With -json it
// measures instead: a latency summary over -count requests and
// -concurrency workers (an http:// URL measures a plaintext baseline).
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
	concurrency := flags.Int("concurrency", 1, "parallel clients (each with its own connections)")
	asJSON := flags.Bool("json", false, "print a latency summary as JSON instead of each answer")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	req, err := http.NewRequest(http.MethodGet, *target, nil)
	if err != nil || (req.URL.Scheme != "https" && req.URL.Scheme != "http") || *connect == "" {
		return fmt.Errorf("%w: -url https://... (or http:// for a plaintext baseline) and -connect host:port are required", cli.ErrUsage)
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
	if !*asJSON {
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
	// Latency summary: -count requests spread over -concurrency workers,
	// a new connection per request (as the qualification measures the
	// whole path, TLS included).
	type result struct {
		d      time.Duration
		status int
		err    error
	}
	results := make(chan result, *count)
	work := make(chan struct{}, *count)
	for i := 0; i < *count; i++ {
		work <- struct{}{}
	}
	close(work)
	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < max(*concurrency, 1); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range work {
				r := req.Clone(context.Background())
				if *header != "" {
					if k, v, ok := cut(*header, ':'); ok {
						r.Header.Set(k, v)
					}
				}
				t := time.Now()
				resp, err := client.Do(r)
				if err != nil {
					results <- result{time.Since(t), 0, err}
					continue
				}
				io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
				resp.Body.Close()
				results <- result{time.Since(t), resp.StatusCode, nil}
			}
		}()
	}
	wg.Wait()
	close(results)
	elapsed := time.Since(start)
	var ds []time.Duration
	errs, server := 0, 0
	lastErr := ""
	for r := range results {
		switch {
		case r.err != nil:
			errs++
			lastErr = r.err.Error()
		case r.status >= 500:
			server++
		}
		ds = append(ds, r.d)
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	pct := func(p float64) float64 {
		if len(ds) == 0 {
			return 0
		}
		return float64(ds[min(len(ds)-1, int(p*float64(len(ds))))].Microseconds()) / 1000
	}
	out := map[string]any{"count": len(ds), "concurrency": *concurrency, "errors": errs, "server_errors": server, "last_error": lastErr,
		"p50_ms": pct(0.50), "p95_ms": pct(0.95), "p99_ms": pct(0.99), "max_ms": pct(1), "elapsed_s": elapsed.Seconds(), "requests_per_s": float64(len(ds)) / elapsed.Seconds()}
	return json.NewEncoder(stdout).Encode(out)
}

func cut(s string, sep byte) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}
