// Package tlsfiles serves TLS from operator-supplied certificate and key
// files: validation of the declared client-certificate mode, reloading
// replaced files without a restart (a broken replacement is refused and the
// previous certificate keeps serving) and CA pool loading. The Sentry
// gateway and the restoration path share it so both terminate TLS under the
// same rules.
package tlsfiles

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Config enables a TLS listener with an operator-supplied certificate.
// The certificate and key files are re-read when they change (checked at
// most every reload_check_ms, default 1000 ms); a replacement that fails to
// load is refused and the previous certificate keeps serving. client_auth is
// none (default), request (verify a certificate when one is presented) or
// require (a verified certificate from client_ca_file is mandatory). http2
// (where the caller offers it, default on) offers HTTP/2 through ALPN.
type Config struct {
	CertFile      string `json:"cert_file"`
	KeyFile       string `json:"key_file"`
	ClientAuth    string `json:"client_auth,omitempty"`
	ClientCAFile  string `json:"client_ca_file,omitempty"`
	MinVersion    string `json:"min_version,omitempty"`
	HTTP2         *bool  `json:"http2,omitempty"`
	ReloadCheckMS int    `json:"reload_check_ms,omitempty"`
}

// Validate checks the declared files, client authentication and version.
func (t *Config) Validate() error {
	if t.CertFile == "" || t.KeyFile == "" {
		return errors.New("tls needs cert_file and key_file")
	}
	switch t.ClientAuth {
	case "", "none":
		if t.ClientCAFile != "" {
			return errors.New("client_ca_file requires client_auth request or require")
		}
	case "request", "require":
		if t.ClientCAFile == "" {
			return errors.New("client_auth request/require needs client_ca_file")
		}
	default:
		return fmt.Errorf("client_auth must be none, request or require, not %q", t.ClientAuth)
	}
	switch t.MinVersion {
	case "", "1.2", "1.3":
	default:
		return errors.New("min_version must be 1.2 or 1.3")
	}
	if t.ReloadCheckMS < 0 {
		return errors.New("reload_check_ms must not be negative")
	}
	return nil
}

// Stats count certificate reloads (health and tests).
type Stats struct {
	Reloads      atomic.Int64
	ReloadErrors atomic.Int64
}

// certReloader serves the current certificate and picks up replaced files.
type certReloader struct {
	certFile, keyFile string
	interval          time.Duration
	log               *slog.Logger
	stats             *Stats

	mu        sync.Mutex
	cert      *tls.Certificate
	certMod   time.Time
	keyMod    time.Time
	lastCheck time.Time
}

func newCertReloader(certFile, keyFile string, interval time.Duration, log *slog.Logger, stats *Stats) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile, interval: interval, log: log, stats: stats}
	cert, cm, km, err := r.load()
	if err != nil {
		return nil, err
	}
	r.cert, r.certMod, r.keyMod, r.lastCheck = cert, cm, km, time.Now()
	return r, nil
}

func (r *certReloader) load() (*tls.Certificate, time.Time, time.Time, error) {
	ci, err := os.Stat(r.certFile)
	if err != nil {
		return nil, time.Time{}, time.Time{}, fmt.Errorf("certificate file: %w", err)
	}
	ki, err := os.Stat(r.keyFile)
	if err != nil {
		return nil, time.Time{}, time.Time{}, fmt.Errorf("key file: %w", err)
	}
	if ki.Mode().Perm()&0o077 != 0 {
		return nil, time.Time{}, time.Time{}, errors.New("certificate key file must not be accessible by group or other users")
	}
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return nil, time.Time{}, time.Time{}, fmt.Errorf("load certificate: %w", err)
	}
	if cert.Leaf != nil && time.Now().After(cert.Leaf.NotAfter) {
		return nil, time.Time{}, time.Time{}, errors.New("certificate has expired")
	}
	return &cert, ci.ModTime(), ki.ModTime(), nil
}

// get returns the certificate, first checking whether the files changed.
func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.lastCheck) >= r.interval {
		r.lastCheck = time.Now()
		ci, err1 := os.Stat(r.certFile)
		ki, err2 := os.Stat(r.keyFile)
		if err1 == nil && err2 == nil && (!ci.ModTime().Equal(r.certMod) || !ki.ModTime().Equal(r.keyMod)) {
			cert, cm, km, err := r.load()
			if err != nil {
				// Keep serving the previous certificate; remember the
				// failed files so the error is reported once per change.
				r.certMod, r.keyMod = ci.ModTime(), ki.ModTime()
				r.stats.ReloadErrors.Add(1)
				r.log.Error("certificate reload refused; the previous certificate stays in use", "error", err.Error())
			} else {
				r.cert, r.certMod, r.keyMod = cert, cm, km
				r.stats.Reloads.Add(1)
				r.log.Info("certificate reloaded")
			}
		}
	}
	return r.cert, nil
}

// ServerConfig builds a listener TLS configuration. resolve maps the
// configured file names to paths (relative names are the caller's to
// resolve); http2 offers h2 through ALPN unless the configuration turns it
// off. stats may be nil.
func ServerConfig(t *Config, resolve func(string) string, http2 bool, log *slog.Logger, stats *Stats) (*tls.Config, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	if stats == nil {
		stats = &Stats{}
	}
	interval := time.Duration(t.ReloadCheckMS) * time.Millisecond
	if interval == 0 {
		interval = time.Second
	}
	reloader, err := newCertReloader(resolve(t.CertFile), resolve(t.KeyFile), interval, log, stats)
	if err != nil {
		return nil, err
	}
	out := &tls.Config{GetCertificate: reloader.get, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	if t.MinVersion == "1.3" {
		out.MinVersion = tls.VersionTLS13
	}
	if http2 && (t.HTTP2 == nil || *t.HTTP2) {
		out.NextProtos = []string{"h2", "http/1.1"}
	}
	if t.ClientAuth == "request" || t.ClientAuth == "require" {
		pool, err := LoadPool(resolve(t.ClientCAFile))
		if err != nil {
			return nil, fmt.Errorf("client_ca_file: %w", err)
		}
		out.ClientCAs = pool
		out.ClientAuth = tls.VerifyClientCertIfGiven
		if t.ClientAuth == "require" {
			out.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}
	return out, nil
}

// LoadPool reads a PEM CA bundle.
func LoadPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("no PEM certificates found")
	}
	return pool, nil
}
