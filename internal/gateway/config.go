package gateway

import (
	"time"

	"github.com/drost-ai/sentry/internal/gateway/spool"
	"github.com/drost-ai/sentry/internal/gatewayconfig"
)

const (
	ConfigFormat        = gatewayconfig.ConfigFormat
	ConfigFormatV2      = gatewayconfig.ConfigFormatV2
	ActivationObserving = gatewayconfig.ActivationObserving
)

type Config = gatewayconfig.Config
type DeliverySettings = gatewayconfig.DeliverySettings
type Diagnostics = gatewayconfig.Diagnostics
type ListenerConfig = gatewayconfig.ListenerConfig
type LiveSettings = gatewayconfig.LiveSettings
type TrustConfig = gatewayconfig.TrustConfig
type Limits = gatewayconfig.Limits
type TLSConfig = gatewayconfig.TLSConfig
type UpstreamTLS = gatewayconfig.UpstreamTLS
type IngressReceiptConfig = gatewayconfig.IngressReceiptConfig
type ObservationConfig = gatewayconfig.ObservationConfig

func LoadConfig(path string) (*Config, error) {
	return gatewayconfig.LoadConfig(path)
}

func ObservationConfigDigest(cfg *Config) (string, error) {
	return gatewayconfig.ObservationConfigDigest(cfg)
}

// liveConfig returns the spool live configuration, or nil when disabled.
func liveConfig(c *Config) *spool.LiveConfig {
	if c.Format != ConfigFormatV2 || (c.Live != nil && c.Live.Disabled) {
		return nil
	}
	lc := &spool.LiveConfig{}
	if l := c.Live; l != nil {
		lc.After = time.Duration(l.AfterMS) * time.Millisecond
		lc.SegmentBytes, lc.MaxSegmentBytes = l.SegmentBytes, l.MaxSegmentBytes
		lc.SegmentInterval = time.Duration(l.SegmentIntervalMS) * time.Millisecond
	}
	return lc
}
