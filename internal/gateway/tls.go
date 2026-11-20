package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"

	"github.com/drost-ai/sentry/internal/tlsfiles"
)

// CertStats count certificate reloads (health and tests).
type CertStats = tlsfiles.Stats

// listenerTLS builds the TLS configuration of a listener. v1
// configurations keep E01's HTTP/1.1-only ALPN.
func listenerTLS(cfg *Config, t *TLSConfig, log *slog.Logger, stats *CertStats) (*tls.Config, error) {
	return tlsfiles.ServerConfig(t, cfg.Path, cfg.Format == ConfigFormatV2, log, stats)
}

func loadPool(path string) (*x509.CertPool, error) { return tlsfiles.LoadPool(path) }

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
