// Package agent is the node sensor agent (cmd/sentry-sensor,
// docs/e05-sensor-contract.md section 8): it follows the node's Tetragon
// export (process, file and flow planes), keeps the node inventory,
// attributes events to pod lifetimes, binds them to configured targets,
// seals sensor records in the encrypted local spool, delivers them to the
// platform with per-target sensor credentials, and states its coverage in
// heartbeats and gap records. It loads no collector policy and holds no
// credential beyond its sensor tokens.
package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// ConfigFormat identifies the agent configuration document.
const ConfigFormat = "drost.sentry.sensor-agent-config.v1"

// TargetConfig binds a target to namespaces on this node.
type TargetConfig struct {
	Target string `json:"target"`
	// Producer is this node's producer name for the target; "{node}"
	// expands to the first 12 hex digits of the node UID.
	Producer string `json:"producer"`
	// TokenFile holds the sensor credential; "{node}" expands as above.
	TokenFile string `json:"token_file"`
	// Namespaces whose workloads belong to the target (by name; the
	// binding revision is the configuration's revision).
	Namespaces []string `json:"namespaces"`
	// Planes the target collects (process, file, flow, log, inventory).
	Planes []string `json:"planes"`
}

// TetragonConfig locates the node's Tetragon export.
type TetragonConfig struct {
	ExportFile string `json:"export_file"`
	// MetricsURL is the collector's metrics endpoint; "{host_ip}" expands
	// to HOST_IP from the downward API (a host-network collector).
	MetricsURL string `json:"metrics_url,omitempty"`
	Version    string `json:"version"`
	// PolicyFiles are the observation policies in force (digested into the
	// policy revision; their content is operator-owned).
	PolicyFiles []string `json:"policy_files,omitempty"`
}

// CRIConfig locates container logs.
type CRIConfig struct {
	PodLogRoot string `json:"pod_log_root"`
}

// Config is the agent configuration.
type Config struct {
	Format         string          `json:"format"`
	Revision       int             `json:"revision"`
	Installation   string          `json:"installation"`
	PlatformURL    string          `json:"platform_url"`
	PlatformCAFile string          `json:"platform_ca_file,omitempty"`
	NodeName       string          `json:"node_name"`
	StateDir       string          `json:"state_dir"`
	SpoolKeyFile   string          `json:"spool_key_file"`
	SpoolMaxBytes  int64           `json:"spool_max_bytes"`
	Targets        []TargetConfig  `json:"targets"`
	Tetragon       *TetragonConfig `json:"tetragon,omitempty"`
	CRI            *CRIConfig      `json:"cri,omitempty"`
	// ProbeDir is where file probes are written (inside the file
	// observation policy's scope).
	ProbeDir string `json:"probe_dir,omitempty"`
	// AttributionWaitSeconds bounds how long an event waits for its
	// container's metadata before it is reported as unattributed.
	AttributionWaitSeconds int `json:"attribution_wait_seconds,omitempty"`
	// ProbeIntervalSeconds is the end-to-end probe interval.
	ProbeIntervalSeconds int `json:"probe_interval_seconds,omitempty"`
	// ProbeCommand, when set, is executed (with the probe argument and
	// nonce appended) as the process probe instead of the agent binary.
	ProbeCommand []string `json:"probe_command,omitempty"`
	// Kubernetes overrides the in-cluster API access (fixtures); it never
	// reads a kubeconfig.
	Kubernetes *KubernetesConfig `json:"kubernetes,omitempty"`
}

// KubernetesConfig is explicit API access.
type KubernetesConfig struct {
	Server    string `json:"server"`
	TokenFile string `json:"token_file"`
	CAFile    string `json:"ca_file"`
}

// LoadConfig reads and validates a configuration file. NODE_NAME in the
// environment (the downward API) fills an empty node name, and HOST_IP
// expands "{host_ip}" in the collector metrics URL.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("sensor agent config: %w", err)
	}
	if c.NodeName == "" {
		c.NodeName = os.Getenv("NODE_NAME")
	}
	if t := c.Tetragon; t != nil && strings.Contains(t.MetricsURL, "{host_ip}") {
		ip := os.Getenv("HOST_IP")
		if net.ParseIP(ip) == nil {
			return nil, errors.New("tetragon.metrics_url names {host_ip} but HOST_IP is not an IP address")
		}
		if strings.Contains(ip, ":") {
			ip = "[" + ip + "]" // IPv6 in a URL authority
		}
		t.MetricsURL = strings.ReplaceAll(t.MetricsURL, "{host_ip}", ip)
	}
	return &c, c.Validate()
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	switch {
	case c.Format != ConfigFormat:
		return fmt.Errorf("sensor agent config format must be %s", ConfigFormat)
	case !contract.ValidName(c.Installation):
		return errors.New("installation does not match the name grammar")
	case c.PlatformURL == "":
		return errors.New("platform_url is required")
	case c.NodeName == "":
		return errors.New("node_name is required (or NODE_NAME from the downward API)")
	case c.StateDir == "" || c.SpoolKeyFile == "":
		return errors.New("state_dir and spool_key_file are required")
	case len(c.Targets) == 0:
		return errors.New("at least one target is required")
	}
	seen := map[string]bool{}
	for _, t := range c.Targets {
		if !contract.ValidName(t.Target) || seen[t.Target] {
			return fmt.Errorf("target %q is invalid or repeated", t.Target)
		}
		seen[t.Target] = true
		if t.Producer == "" || t.TokenFile == "" || len(t.Namespaces) == 0 || len(t.Planes) == 0 {
			return fmt.Errorf("target %s needs producer, token_file, namespaces and planes", t.Target)
		}
		for _, p := range t.Planes {
			if !contract.IsSensorPlane(p) || p == contract.PlaneAudit {
				return fmt.Errorf("target %s: plane %q is not a node plane", t.Target, p)
			}
		}
	}
	return nil
}

func (c *Config) attributionWait() time.Duration {
	if c.AttributionWaitSeconds > 0 {
		return time.Duration(c.AttributionWaitSeconds) * time.Second
	}
	return 30 * time.Second
}

func (c *Config) probeInterval() time.Duration {
	if c.ProbeIntervalSeconds > 0 {
		return time.Duration(c.ProbeIntervalSeconds) * time.Second
	}
	return time.Minute
}

// expand replaces {node} with the node's short UID.
func expand(s, nodeUID string) string {
	return strings.ReplaceAll(s, "{node}", strings.ReplaceAll(nodeUID, "-", "")[:12])
}

// PolicyRevision digests the agent's observation configuration: the
// collector version, the observation policy files and the target
// bindings. It changes whenever what the agent collects changes.
func (c *Config) PolicyRevision() (string, error) {
	h := sha256.New()
	fmt.Fprintf(h, "revision=%d\n", c.Revision)
	if c.Tetragon != nil {
		fmt.Fprintf(h, "tetragon=%s\n", c.Tetragon.Version)
		files := append([]string(nil), c.Tetragon.PolicyFiles...)
		sort.Strings(files)
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				return "", fmt.Errorf("observation policy %s: %w", f, err)
			}
			s := sha256.Sum256(data)
			fmt.Fprintf(h, "policy=%s\n", hex.EncodeToString(s[:]))
		}
	}
	for _, t := range c.Targets {
		fmt.Fprintf(h, "target=%s namespaces=%s planes=%s\n", t.Target, strings.Join(t.Namespaces, ","), strings.Join(t.Planes, ","))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
