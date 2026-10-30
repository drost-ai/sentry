package sensorctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
)

// ProfileFormat identifies the sensor profile.
const ProfileFormat = "drost.sentry.sensor-profile.v1"

// Profile is everything an installation of the sensors needs, typed: no
// free-form manifest, value or command can be expressed in it.
type Profile struct {
	Format       string `json:"format"`
	Installation string `json:"installation"`
	// Kubernetes is the operator's access (never given to the agents).
	Kubernetes struct {
		Kubeconfig string `json:"kubeconfig"` // JSON form
		Context    string `json:"context"`
	} `json:"kubernetes"`
	// Platform is the Sentry platform the agents deliver to; the admin
	// token registers sources and issues sensor credentials, the verify
	// token (a reader or defender with a grant on every target) reads
	// coverage.
	Platform struct {
		URL             string `json:"url"`
		CAFile          string `json:"ca_file,omitempty"`
		AdminTokenFile  string `json:"admin_token_file"`
		VerifyTokenFile string `json:"verify_token_file"`
	} `json:"platform"`
	// Namespace holds the sensor's own objects (created and owned).
	Namespace string `json:"namespace"`
	// Image is the sentry-sensor image by digest.
	Image struct {
		Reference  string `json:"reference"`
		PullPolicy string `json:"pull_policy"` // IfNotPresent | Never
	} `json:"image"`
	// Tetragon is the collector the customer installed: Sentry reads its
	// export and metrics only.
	Tetragon struct {
		Version     string            `json:"version"`
		ExportDir   string            `json:"export_dir"`
		MetricsPort int               `json:"metrics_port"`
		Policies    map[string]string `json:"policies"` // observation policy name -> plane
		// FileProbeDir is a directory inside a file policy's watched prefix
		// where the agent writes its file probe (an emptyDir); without it
		// the file plane is available but never verified end to end.
		FileProbeDir string `json:"file_probe_dir,omitempty"`
	} `json:"tetragon"`
	// PodLogRoot enables the log plane (kubelet's /var/log/pods).
	PodLogRoot string `json:"pod_log_root,omitempty"`
	// Audit enables the cluster-scoped audit agent: it reads the API
	// server's audit log on its node (log_dir, log_file, node_selector), or
	// on EKS the cluster's CloudWatch Logs group (cloudwatch).
	Audit *AuditSource `json:"audit,omitempty"`
	// Targets bind namespaces to Sentry targets.
	Targets []struct {
		Target             string   `json:"target"`
		Namespaces         []string `json:"namespaces"`
		Planes             []string `json:"planes"`
		AuditNamespaces    []string `json:"audit_namespaces,omitempty"`
		AuditClusterScoped bool     `json:"audit_cluster_scoped,omitempty"`
	} `json:"targets"`
	// NodeSelector limits the node agents (nodes without it report kernel
	// coverage unavailable by having no source).
	NodeSelector map[string]string `json:"node_selector,omitempty"`
	// StateFile records what an apply created (owner-only, local).
	StateFile string `json:"state_file"`

	dir string
}

var (
	digestRef = regexp.MustCompile(`^[a-z0-9.\-/:]+@sha256:[0-9a-f]{64}$`)
	dnsLabel  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	labelKey  = regexp.MustCompile(`^([a-z0-9.-]{1,253}/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)
)

// LoadProfile reads and validates a profile; relative paths are relative
// to the profile's directory.
func LoadProfile(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseProfile(data, filepath.Dir(path))
}

// ParseProfile decodes and validates a profile whose relative paths
// resolve against dir.
func ParseProfile(data []byte, dir string) (*Profile, error) {
	var p Profile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("sensor profile: %w", err)
	}
	p.dir = dir
	return &p, p.Validate()
}

// Path resolves a profile path.
func (p *Profile) Path(f string) string {
	if f == "" || filepath.IsAbs(f) {
		return f
	}
	return filepath.Join(p.dir, f)
}

func validSelector(m map[string]string) bool {
	for k, v := range m {
		if !labelKey.MatchString(k) || len(v) > 63 {
			return false
		}
	}
	return true
}

// Validate checks the profile without touching anything.
func (p *Profile) Validate() error {
	switch {
	case p.Format != ProfileFormat:
		return fmt.Errorf("format must be %s", ProfileFormat)
	case !contract.ValidName(p.Installation):
		return errors.New("installation does not match the name grammar")
	case p.Kubernetes.Kubeconfig == "":
		return errors.New("kubernetes.kubeconfig is required")
	case !strings.HasPrefix(p.Platform.URL, "https://"):
		return errors.New("platform.url must be https (the agents verify the platform's certificate)")
	case p.Platform.AdminTokenFile == "" || p.Platform.VerifyTokenFile == "":
		return errors.New("platform.admin_token_file and platform.verify_token_file are required")
	case !dnsLabel.MatchString(p.Namespace) || strings.HasPrefix(p.Namespace, "kube-"):
		return errors.New("namespace must be a DNS label outside kube-*")
	case !digestRef.MatchString(p.Image.Reference):
		return errors.New("image.reference must name the sentry-sensor image by digest (name@sha256:...)")
	case p.Image.PullPolicy != "IfNotPresent" && p.Image.PullPolicy != "Never":
		return errors.New("image.pull_policy is IfNotPresent or Never (a digest never needs Always)")
	case p.Tetragon.Version == "" || !filepath.IsAbs(p.Tetragon.ExportDir) || p.Tetragon.MetricsPort <= 0 || p.Tetragon.MetricsPort > 65535:
		return errors.New("tetragon.version, an absolute tetragon.export_dir and tetragon.metrics_port are required")
	case p.PodLogRoot != "" && !filepath.IsAbs(p.PodLogRoot):
		return errors.New("pod_log_root must be absolute")
	case len(p.Targets) == 0:
		return errors.New("at least one target is required")
	case !validSelector(p.NodeSelector):
		return errors.New("node_selector has an invalid label")
	case p.StateFile == "":
		return errors.New("state_file is required")
	}
	for name, plane := range p.Tetragon.Policies {
		if !dnsLabel.MatchString(name) || (plane != contract.PlaneProcess && plane != contract.PlaneFile && plane != contract.PlaneFlow) {
			return fmt.Errorf("tetragon.policies: %q -> %q is not a policy name and kernel plane", name, plane)
		}
	}
	if a := p.Audit; a != nil {
		switch {
		case a.CloudWatch != nil:
			if err := a.CloudWatch.validate(); err != nil {
				return err
			}
			if a.LogDir != "" || a.LogFile != "" || a.APIServerVersion == "" {
				return errors.New("audit.cloudwatch reads the provider, not a log file: drop log_dir/log_file and state apiserver_version (the EKS version)")
			}
			if a.CloudWatch.StateClaim == "" && (len(a.NodeSelector) == 0 || !validSelector(a.NodeSelector)) {
				return errors.New("audit.cloudwatch keeps its spool on a PersistentVolumeClaim (cloudwatch.state_claim) or, pinned by node_selector, on its node")
			}
		case !filepath.IsAbs(a.LogDir) || strings.Contains(a.LogFile, "/") || a.LogFile == "" || a.APIServerVersion == "" || len(a.NodeSelector) == 0 || !validSelector(a.NodeSelector):
			return errors.New("audit needs an absolute log_dir, a log_file name, apiserver_version and a node_selector for the API server's node")
		case a.PolicyFile == "":
			return errors.New("audit.policy_file is the API server's audit policy (its digest is stated in records)")
		}
	}
	seen := map[string]bool{}
	for _, t := range p.Targets {
		if !contract.ValidName(t.Target) || seen[t.Target] || len(t.Namespaces) == 0 {
			return fmt.Errorf("target %q is invalid, repeated or binds no namespace", t.Target)
		}
		seen[t.Target] = true
		for _, ns := range append(append([]string{}, t.Namespaces...), t.AuditNamespaces...) {
			if !dnsLabel.MatchString(ns) {
				return fmt.Errorf("target %s: namespace %q is not a DNS label", t.Target, ns)
			}
		}
		for _, pl := range t.Planes {
			switch {
			case pl == contract.PlaneAudit && p.Audit == nil:
				return fmt.Errorf("target %s: the audit plane needs the audit section", t.Target)
			case pl == contract.PlaneLog && p.PodLogRoot == "":
				return fmt.Errorf("target %s: the log plane needs pod_log_root", t.Target)
			case !contract.IsSensorPlane(pl):
				return fmt.Errorf("target %s: unknown plane %q", t.Target, pl)
			}
		}
		if !slices.Contains(t.Planes, contract.PlaneAudit) && (len(t.AuditNamespaces) > 0 || t.AuditClusterScoped) {
			return fmt.Errorf("target %s: audit settings without the audit plane", t.Target)
		}
	}
	return nil
}

// nodePlanes and auditPlanes split a target's planes by agent.
func nodePlanes(planes []string) []string {
	var out []string
	for _, p := range planes {
		if p != contract.PlaneAudit {
			out = append(out, p)
		}
	}
	return out
}

// CloudWatchSource is the EKS audit source: the cluster's CloudWatch Logs
// group, read with the role the operator granted the audit agent's
// service account (docs/kubernetes-sensors.md, "EKS audit").
type CloudWatchSource struct {
	Region       string `json:"region"`
	LogGroup     string `json:"log_group"`
	StreamPrefix string `json:"stream_prefix,omitempty"`
	Endpoint     string `json:"endpoint,omitempty"`
	// Credentials is web_identity (IRSA: role_arn annotates the service
	// account) or container (EKS Pod Identity: the association is made in
	// EKS).
	Credentials string `json:"credentials"`
	RoleARN     string `json:"role_arn,omitempty"`
	// StateClaim is an existing PersistentVolumeClaim for the spool and
	// checkpoint, so they survive rescheduling.
	StateClaim           string  `json:"state_claim,omitempty"`
	PollSeconds          int     `json:"poll_seconds,omitempty"`
	OverlapSeconds       int     `json:"overlap_seconds,omitempty"`
	MaxRequestsPerSecond float64 `json:"max_requests_per_second,omitempty"`
}

var (
	regionRE  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	roleARNRE = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
)

func (c *CloudWatchSource) validate() error {
	switch {
	case !regionRE.MatchString(c.Region):
		return fmt.Errorf("audit.cloudwatch.region %q is not a region", c.Region)
	case !strings.HasPrefix(c.LogGroup, "/aws/eks/") || !strings.HasSuffix(c.LogGroup, "/cluster"):
		return errors.New("audit.cloudwatch.log_group is the cluster's group, /aws/eks/<cluster>/cluster")
	case c.Credentials == "web_identity" && !roleARNRE.MatchString(c.RoleARN):
		return errors.New("audit.cloudwatch with web_identity names the IAM role (role_arn) its service account assumes")
	case c.Credentials == "container" && c.RoleARN != "":
		return errors.New("audit.cloudwatch with container credentials takes its role from the EKS Pod Identity association, not role_arn")
	case c.Credentials != "web_identity" && c.Credentials != "container":
		return errors.New("audit.cloudwatch.credentials is web_identity (IRSA) or container (EKS Pod Identity)")
	case c.Endpoint != "" && !strings.HasPrefix(c.Endpoint, "https://"):
		return errors.New("audit.cloudwatch.endpoint must be https")
	case c.StateClaim != "" && !dnsLabel.MatchString(c.StateClaim):
		return errors.New("audit.cloudwatch.state_claim is a PersistentVolumeClaim name")
	case c.PollSeconds < 0 || c.OverlapSeconds < 0 || c.MaxRequestsPerSecond < 0 || c.MaxRequestsPerSecond > 5:
		return errors.New("audit.cloudwatch limits are non-negative and at most 5 requests per second")
	}
	return nil
}

// AuditSource locates the API server's audit events for the cluster-scoped
// agent: its audit log on its node, or on EKS its CloudWatch Logs group.
type AuditSource struct {
	LogDir           string            `json:"log_dir,omitempty"`
	LogFile          string            `json:"log_file,omitempty"`
	PolicyFile       string            `json:"policy_file,omitempty"` // local copy of the API server's policy
	APIServerVersion string            `json:"apiserver_version"`
	OmitStages       []string          `json:"omit_stages,omitempty"`
	NodeSelector     map[string]string `json:"node_selector,omitempty"`
	CloudWatch       *CloudWatchSource `json:"cloudwatch,omitempty"`
}
