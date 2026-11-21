// Package platform assembles the sentry-platform process: configuration,
// the catalog, authentication, the API, ingestion, detection, actions and
// verification.
package platform

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

// ConfigFormat identifies a platform configuration file.
const ConfigFormat = "drost.sentry.platform-config.v1"

// Optional configuration fields added after the format's first release
// (E04): frontdoors, and probe_client_cert_file with
// probe_client_key_file.
const (
	ConfigFeatureFrontDoors  = "frontdoors"
	ConfigFeatureProbeClient = "probe_client_certificate"
	// ConfigFeatureSensorCatalogLimit is sensor_catalog_limit_bytes.
	ConfigFeatureSensorCatalogLimit = "sensor_catalog_limit"
	ConfigFeatureMetadata           = "metadata_lifecycle"
	ConfigFeatureWriterLanes        = "experimental_writer_lanes"
)

// ConfigFeatures are the optional configuration fields this platform
// reads; release manifests list them (compatibility.platform_config_features).
const ConfigFeatureCatalogBootstrap = "catalog_bootstrap_identity_v1"

const ConfigFeatureSharedPayloads = "shared_payload_files"
const ConfigFeatureGroupRetention = "group_retention_v1"
const ConfigFeatureScopedNativeReads = "scoped_native_readers"

// ConfigFeatureIncidentProtection is incident_protection_seconds.
const ConfigFeatureIncidentProtection = "incident_protection_horizon"

// ConfigFeatureObservationSizing is the installed observation-only runtime.
const ConfigFeatureObservationSizing = contract.PlatformFeatureObservationSizing

var ConfigFeatures = []string{contract.PlatformFeatureMaterializedBackup, contract.PlatformFeatureGatewayQualificationPeaks, contract.PlatformFeatureIsolatedSizingReport, contract.PlatformFeatureTLSChannelBinding, ConfigFeatureObservationSizing, ConfigFeatureCatalogBootstrap, ConfigFeatureSealedCustodyV1, ConfigFeatureCustodyRuntimeV3, ConfigFeatureCustodyRuntimeV2, ConfigFeatureCustodyRuntime, ConfigFeatureScopedNativeReads, ConfigFeatureGroupRetention, ConfigFeatureSharedPayloads, ConfigFeatureFrontDoors, ConfigFeatureProbeClient, ConfigFeatureSensorCatalogLimit, ConfigFeatureMetadata, ConfigFeatureWriterLanes, ConfigFeatureIncidentProtection}

// Config is the platform process configuration. Relative paths resolve
// against the configuration file's directory.
type Config struct {
	CatalogBootstrapFile          string                `json:"catalog_bootstrap_file,omitempty"`
	CustodyRuntime                string                `json:"custody_runtime,omitempty"`
	GroupRetention                *store.GroupRetention `json:"group_retention,omitempty"`
	ExperimentalSharedPayloads    bool                  `json:"experimental_shared_payloads,omitempty"`
	ExperimentalScopedNativeReads bool                  `json:"experimental_scoped_native_reads,omitempty"`
	ExperimentalGroupedHTTP       bool                  `json:"experimental_grouped_http,omitempty"`
	Format                        string                `json:"format"`
	Installation                  string                `json:"installation"`
	StateDir                      string                `json:"state_dir"`
	KeyFile                       string                `json:"key_file"`
	Listen                        string                `json:"listen"`
	AdminTokenDigestFile          string                `json:"admin_token_sha256_file"`
	ProbeKeyFile                  string                `json:"probe_key_file,omitempty"`
	// EmergencyKeyFile (E02) is the key shared with a pre-staged emergency
	// restoration path; without it restorations cannot be issued.
	EmergencyKeyFile string `json:"emergency_key_file,omitempty"`
	// FrontDoors (E04) are the independent front doors whose audit logs
	// the platform reconciles: the receipt key is the public key recorded
	// at installation, and only entries signed by it are accepted.
	FrontDoors []FrontDoorConfig `json:"frontdoors,omitempty"`
	// ProbeCAFile replaces the system roots for verification probes to
	// https gateway listeners (verification is never disabled).
	ProbeCAFile string `json:"probe_ca_file,omitempty"`
	// ProbeClientCertFile and ProbeClientKeyFile (E04) are the client
	// certificate verification probes present to a listener that requires
	// one (client_auth require).
	ProbeClientCertFile    string                    `json:"probe_client_cert_file,omitempty"`
	ProbeClientKeyFile     string                    `json:"probe_client_key_file,omitempty"`
	TLS                    *TLSConfig                `json:"tls,omitempty"`
	AllowNonLoopbackListen bool                      `json:"allow_non_loopback_listen,omitempty"`
	AdminAllowNonLoopback  bool                      `json:"admin_allow_non_loopback,omitempty"`
	JournalRetention       uint64                    `json:"journal_retention_events,omitempty"`
	Metadata               *retention.MetadataConfig `json:"metadata,omitempty"`
	// IncidentProtectionSeconds is how long each incident claim on cited
	// evidence lasts under group retention, from that citation
	// (docs/incident-protection-lifecycle.md). Expiry happens only when this
	// is set: without it claims are kept until released otherwise, as before
	// the setting existed, and the detector's health says so. 30 days is the
	// recommended value. It must fit the configured protection budget:
	// protected records >= new protected records per second x this horizon.
	IncidentProtectionSeconds int64 `json:"incident_protection_seconds,omitempty"`
	// SensorCatalogLimitBytes is the bbolt catalog's development limit for
	// sensor evidence: beyond this much live data the platform refuses
	// sensor batches (the agents keep them and state the outage). Default:
	// 75% of the memory the process may use: the host's memory, or a
	// cgroup memory limit on the process (or an ancestor cgroup) when
	// lower, as in a container (E05 measured the envelope met with the
	// catalog within memory and missed beyond it). PostgreSQL catalogs,
	// the sensor production profile, have no such limit.
	SensorCatalogLimitBytes int64 `json:"sensor_catalog_limit_bytes,omitempty"`
	// Catalog (E03) selects the catalog backend (default bbolt).
	Catalog *CatalogConfig `json:"catalog,omitempty"`
	// Archive (E03) enables archival into encrypted segments.
	Archive *ArchiveConfig `json:"archive,omitempty"`
	// Clock replaces the wall clock of the catalog (tests only; never read
	// from configuration files).
	Clock func() time.Time `json:"-"`
	// StoreFaults supplies in-process qualification hooks, never configuration input.
	StoreFaults *store.Faults `json:"-"`

	dir string
}

// FrontDoorConfig names a target's front door and its receipt key file
// (drost.sentry.public-key.v1, role frontdoor-receipts).
type FrontDoorConfig struct {
	Target         string `json:"target"`
	Installation   string `json:"installation"`
	ReceiptKeyFile string `json:"receipt_key_file"`
}

// TLSConfig enables TLS on the platform listener.
type TLSConfig struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

// LoadConfig reads and validates a configuration file. Unknown fields are
// rejected so unsupported configuration fails before any state changes.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("platform config: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	cfg.dir = filepath.Dir(abs)
	return &cfg, cfg.Validate()
}

// RecommendedIncidentProtection is the horizon new configurations should set.
const RecommendedIncidentProtection = 30 * 24 * time.Hour

// IncidentProtection is the configured horizon (zero: claims do not expire).
func (c *Config) IncidentProtection() time.Duration {
	if c.GroupRetention == nil {
		return 0
	}
	return time.Duration(c.IncidentProtectionSeconds) * time.Second
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	if err := c.validateCustodyRuntime(); err != nil {
		return err
	}
	if c.IncidentProtectionSeconds != 0 && (c.IncidentProtectionSeconds < 60 || c.IncidentProtectionSeconds > 3650*86400) {
		return errors.New("incident_protection_seconds must be between 60 seconds and 3650 days")
	}
	if c.IncidentProtectionSeconds != 0 && c.GroupRetention == nil {
		return errors.New("incident_protection_seconds applies only with group_retention")
	}
	if c.GroupRetention != nil {
		if err := c.GroupRetention.Validate(); err != nil {
			return err
		}
		if c.Archive != nil && !c.Archive.ExperimentalIndexedWork {
			return errors.New("group_retention requires indexed archive work to avoid per-record telemetry jobs")
		}
	}
	if c.Metadata != nil {
		if err := c.Metadata.Validate(); err != nil {
			return err
		}
		j := c.Metadata.Journal
		if j.HardCapBytes > 0 && j.RetainBytes == 0 && j.RetainSeconds == 0 && c.JournalRetention == 0 {
			return errors.New("journal admission cap requires a count, age or byte horizon")
		}

	}
	if c.Format != ConfigFormat {
		return fmt.Errorf("platform config format must be %s", ConfigFormat)
	}
	if c.SensorCatalogLimitBytes != 0 && c.SensorCatalogLimitBytes < 1<<30 {
		return errors.New("sensor_catalog_limit_bytes must be at least 1 GiB")
	}
	if !contract.ValidName(c.Installation) {
		return errors.New("installation must match the name grammar")
	}
	if c.StateDir == "" || c.KeyFile == "" || c.AdminTokenDigestFile == "" {
		return errors.New("state_dir, key_file and admin_token_sha256_file are required")
	}
	if c.Catalog != nil {
		if err := c.Catalog.validate(); err != nil {
			return err
		}
	}
	if c.Archive != nil {
		if err := c.Archive.validate(); err != nil {
			return err
		}
	}
	if (c.ProbeClientCertFile == "") != (c.ProbeClientKeyFile == "") {
		return errors.New("probe_client_cert_file and probe_client_key_file go together")
	}
	seen := map[string]bool{}
	for _, fd := range c.FrontDoors {
		if !contract.ValidName(fd.Target) || !contract.ValidName(fd.Installation) || fd.ReceiptKeyFile == "" {
			return errors.New("frontdoors entries need a target, an installation and a receipt_key_file")
		}
		if seen[fd.Target] {
			return fmt.Errorf("frontdoors names target %s twice", fd.Target)
		}
		seen[fd.Target] = true
	}
	return ValidateListen(c.Listen, c.AllowNonLoopbackListen)
}

// ValidateListen requires host:port with a port of at least 1024 and, unless
// allowed, a loopback host.
func ValidateListen(addr string, allowNonLoopback bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1024 || n > 65535 {
		return fmt.Errorf("listen port must be within 1024-65535")
	}
	if allowNonLoopback {
		return nil
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen host %q is not loopback; set allow_non_loopback_listen only for an isolated container network", host)
	}
	return nil
}

// Path resolves p against the configuration directory.
func (c *Config) Path(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.dir, p)
}

// SetDir sets the base directory for relative paths (for in-process use).
func (c *Config) SetDir(dir string) { c.dir = dir }
