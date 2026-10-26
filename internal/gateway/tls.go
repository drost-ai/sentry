package gateway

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

// TLSConfig enables a TLS listener with an operator-supplied certificate.
// The certificate and key files are re-read when they change (checked at
// most every reload_check_ms, default 1000 ms); a replacement that fails to
// load is refused and the previous certificate keeps serving. client_auth is
// none (default), request (verify a certificate when one is presented) or
// require (a verified certificate from client_ca_file is mandatory). http2
// (v2 configurations only, default on) offers HTTP/2 through ALPN.
type TLSConfig struct {
	CertFile      string `json:"cert_file"`
	KeyFile       string `json:"key_file"`
	ClientAuth    string `json:"client_auth,omitempty"`
	ClientCAFile  string `json:"client_ca_file,omitempty"`
	MinVersion    string `json:"min_version,omitempty"`
	HTTP2         *bool  `json:"http2,omitempty"`
	ReloadCheckMS int    `json:"reload_check_ms,omitempty"`
}

// UpstreamTLS verifies an https upstream. Verification is never disabled:
// ca_file replaces the system roots, server_name sets the name checked and
// sent as SNI, and client_cert_file/client_key_file present a client
// certificate (mTLS).
type UpstreamTLS struct {
	CAFile         string `json:"ca_file,omitempty"`
	ServerName     string `json:"server_name,omitempty"`
	ClientCertFile string `json:"client_cert_file,omitempty"`
	ClientKeyFile  string `json:"client_key_file,omitempty"`
}

func (t *TLSConfig) validate() error {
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

// CertStats count certificate reloads (health and tests).
type CertStats struct {
	Reloads      atomic.Int64
	ReloadErrors atomic.Int64
}

// certReloader serves the current certificate and picks up replaced files.
type certReloader struct {
	certFile, keyFile string
	interval          time.Duration
	log               *slog.Logger
	stats             *CertStats

	mu        sync.Mutex
	cert      *tls.Certificate
	certMod   time.Time
	keyMod    time.Time
	lastCheck time.Time
}

func newCertReloader(certFile, keyFile string, interval time.Duration, log *slog.Logger, stats *CertStats) (*certReloader, error) {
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

// listenerTLS builds the TLS configuration of a listener. v1
// configurations keep E01's HTTP/1.1-only ALPN.
func listenerTLS(cfg *Config, t *TLSConfig, log *slog.Logger, stats *CertStats) (*tls.Config, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	interval := time.Duration(t.ReloadCheckMS) * time.Millisecond
	if interval == 0 {
		interval = time.Second
	}
	reloader, err := newCertReloader(cfg.Path(t.CertFile), cfg.Path(t.KeyFile), interval, log, stats)
	if err != nil {
		return nil, err
	}
	out := &tls.Config{GetCertificate: reloader.get, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	if t.MinVersion == "1.3" {
		out.MinVersion = tls.VersionTLS13
	}
	if cfg.Format == ConfigFormatV2 && (t.HTTP2 == nil || *t.HTTP2) {
		out.NextProtos = []string{"h2", "http/1.1"}
	}
	if t.ClientAuth == "request" || t.ClientAuth == "require" {
		pool, err := loadPool(cfg.Path(t.ClientCAFile))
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

func loadPool(path string) (*x509.CertPool, error) {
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

// upstreamTLS builds the upstream client TLS configuration.
func upstreamTLS(cfg *Config) (*tls.Config, error) {
	u := cfg.UpstreamTLS
	if u == nil {
		return nil, nil
	}
	out := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.ServerName}
	if u.CAFile != "" {
		pool, err := loadPool(cfg.Path(u.CAFile))
		if err != nil {
			return nil, fmt.Errorf("upstream ca_file: %w", err)
		}
		out.RootCAs = pool
	}
	if (u.ClientCertFile == "") != (u.ClientKeyFile == "") {
		return nil, errors.New("upstream client_cert_file and client_key_file go together")
	}
	if u.ClientCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.Path(u.ClientCertFile), cfg.Path(u.ClientKeyFile))
		if err != nil {
			return nil, fmt.Errorf("upstream client certificate: %w", err)
		}
		out.Certificates = []tls.Certificate{cert}
	}
	return out, nil
}
