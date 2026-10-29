package sensorctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
)

// PlanFormat identifies a sensor plan.
const PlanFormat = "drost.sentry.sensor-plan.v1"

// Node is a node the node agent runs on.
type Node struct {
	Name    string `json:"name"`
	UID     string `json:"uid"`
	Kernel  string `json:"kernel"`
	Runtime string `json:"runtime"`
}

// Source is a sensor source the plan registers.
type Source struct {
	Target   string   `json:"target"`
	Producer string   `json:"producer"`
	NodeUID  string   `json:"node_uid,omitempty"`
	NodeName string   `json:"node_name,omitempty"`
	Kinds    []string `json:"kinds"`
	Secret   string   `json:"secret"` // the Secret holding its token
}

// Facts are what discovery found (read-only).
type Facts struct {
	// PlatformInstallation is the platform's installation ID (sealed
	// records name it), read from its capabilities.
	PlatformInstallation string            `json:"platform_installation"`
	Context              string            `json:"context"`
	Server               string            `json:"server"`
	Cluster              string            `json:"cluster"`
	KubeSystemUID        string            `json:"kube_system_uid"`
	APIServerVersion     string            `json:"apiserver_version"`
	Nodes                []Node            `json:"nodes"`
	Unselected           []string          `json:"unselected_nodes"`
	Tetragon             []string          `json:"tetragon"` // namespace/name image of each Tetragon DaemonSet
	Policies             []Policy          `json:"policies"`
	Ownership            map[string]string `json:"ownership"` // object path -> absent | owned | foreign
	PodSecurity          map[string]string `json:"pod_security,omitempty"`
}

// Plan is the reviewable plan: everything apply will do, bound by its
// digest (secret values are never part of it).
type Plan struct {
	Format        string   `json:"format"`
	Installation  string   `json:"installation"`
	ProfileDigest string   `json:"profile_digest"`
	Facts         Facts    `json:"facts"`
	Sources       []Source `json:"sources"`
	Secrets       []string `json:"secrets"`
	Objects       []Object `json:"objects"`
	Warnings      []string `json:"warnings"`
	NotPerformed  []string `json:"not_performed"`
	Digest        string   `json:"digest"`
}

// forbiddenActions are enforcement actions an observation policy must not
// carry (docs/e05-sensor-contract.md section 11).
var forbiddenActions = map[string]bool{"sigkill": true, "override": true, "signal": true, "notifyenforcer": true}

// enforcing reports the enforcement actions a policy spec carries.
func enforcing(v any) []string {
	var out []string
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if k == "action" {
				if s, ok := val.(string); ok && forbiddenActions[strings.ToLower(s)] {
					out = append(out, s)
				}
			}
			out = append(out, enforcing(val)...)
		}
	case []any:
		for _, val := range x {
			out = append(out, enforcing(val)...)
		}
	}
	return out
}

func selected(labels, selector map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// Discover reads the cluster without changing it.
func Discover(ctx context.Context, p *Profile, k *Kube) (*Facts, error) {
	f := &Facts{Context: k.Context, Server: k.Server, Ownership: map[string]string{}}
	var ks struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if err := k.Get(ctx, "/api/v1/namespaces/kube-system", &ks); err != nil {
		return nil, fmt.Errorf("kube-system: %w", err)
	}
	f.KubeSystemUID, f.Cluster = ks.Metadata.UID, contract.ClusterIncarnation(k.CAFingerprint, ks.Metadata.UID)
	var ver struct {
		GitVersion string `json:"gitVersion"`
	}
	if err := k.Get(ctx, "/version", &ver); err == nil {
		f.APIServerVersion = ver.GitVersion
	}
	var nodes struct {
		Items []struct {
			Metadata struct {
				Name   string            `json:"name"`
				UID    string            `json:"uid"`
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Status struct {
				NodeInfo struct {
					KernelVersion           string `json:"kernelVersion"`
					ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
				} `json:"nodeInfo"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := k.Get(ctx, "/api/v1/nodes", &nodes); err != nil {
		return nil, fmt.Errorf("nodes: %w", err)
	}
	for _, n := range nodes.Items {
		if !selected(n.Metadata.Labels, p.NodeSelector) {
			f.Unselected = append(f.Unselected, n.Metadata.Name)
			continue
		}
		f.Nodes = append(f.Nodes, Node{Name: n.Metadata.Name, UID: n.Metadata.UID, Kernel: n.Status.NodeInfo.KernelVersion, Runtime: n.Status.NodeInfo.ContainerRuntimeVersion})
	}
	sort.Slice(f.Nodes, func(i, j int) bool { return f.Nodes[i].Name < f.Nodes[j].Name })
	var ds struct {
		Items []struct {
			Metadata struct {
				Namespace string `json:"namespace"`
				Name      string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Name  string `json:"name"`
							Image string `json:"image"`
						} `json:"containers"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := k.Get(ctx, "/apis/apps/v1/daemonsets?labelSelector=app.kubernetes.io%2Fname%3Dtetragon", &ds); err == nil {
		for _, d := range ds.Items {
			for _, c := range d.Spec.Template.Spec.Containers {
				if c.Name == "tetragon" {
					f.Tetragon = append(f.Tetragon, d.Metadata.Namespace+"/"+d.Metadata.Name+" "+c.Image)
				}
			}
		}
	}
	var names []string
	for name := range p.Tetragon.Policies {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		var tp struct {
			Spec json.RawMessage `json:"spec"`
		}
		if err := k.Get(ctx, "/apis/cilium.io/v1alpha1/tracingpolicies/"+name, &tp); err != nil {
			return nil, fmt.Errorf("observation policy %s: %w", name, err)
		}
		f.Policies = append(f.Policies, Policy{Name: name, Plane: p.Tetragon.Policies[name], Spec: tp.Spec})
	}
	var nsObj struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
	}
	if err := k.Get(ctx, "/api/v1/namespaces/"+p.Namespace, &nsObj); err == nil {
		for key, v := range nsObj.Metadata.Labels {
			if strings.HasPrefix(key, "pod-security.kubernetes.io/") {
				if f.PodSecurity == nil {
					f.PodSecurity = map[string]string{}
				}
				f.PodSecurity[key] = v
			}
		}
	}
	return f, nil
}

// ownership classifies an existing object at path.
func ownership(ctx context.Context, p *Profile, k *Kube, path string) (string, string, error) {
	var obj struct {
		Metadata struct {
			UID    string            `json:"uid"`
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
	}
	err := k.Get(ctx, path, &obj)
	if IsNotFound(err) {
		return "absent", "", nil
	}
	if err != nil {
		return "", "", err
	}
	if obj.Metadata.Labels["app.kubernetes.io/managed-by"] == "drostctl" && obj.Metadata.Labels["drost.ai/installation"] == p.Installation {
		return "owned", obj.Metadata.UID, nil
	}
	return "foreign", obj.Metadata.UID, nil
}

// readInputs reads the local files a plan binds.
func readInputs(p *Profile, f *Facts) (renderInput, error) {
	in := renderInput{Policies: f.Policies, PlatformInstallation: f.PlatformInstallation}
	var err error
	if p.Platform.CAFile != "" {
		if in.PlatformCA, err = os.ReadFile(p.Path(p.Platform.CAFile)); err != nil {
			return in, fmt.Errorf("platform CA: %w", err)
		}
	}
	if p.Audit != nil && p.Audit.PolicyFile != "" {
		if in.AuditPolicy, err = os.ReadFile(p.Path(p.Audit.PolicyFile)); err != nil {
			return in, fmt.Errorf("audit policy: %w", err)
		}
	}
	return in, nil
}

// BuildPlan discovers the cluster and computes the plan.
func BuildPlan(ctx context.Context, p *Profile, k *Kube) (*Plan, error) {
	f, err := Discover(ctx, p, k)
	if err != nil {
		return nil, err
	}
	admin, _, err := Platform(p)
	if err != nil {
		return nil, err
	}
	var caps contract.Capabilities
	if err := admin.Do(ctx, "GET", "/v1/capabilities", nil, &caps); err != nil {
		return nil, fmt.Errorf("platform capabilities: %w", err)
	}
	if !contract.ValidName(caps.Installation) {
		return nil, fmt.Errorf("platform installation %q is not a name", caps.Installation)
	}
	f.PlatformInstallation = caps.Installation
	pl := &Plan{Format: PlanFormat, Installation: p.Installation, ProfileDigest: digestOf(p), Facts: *f, Warnings: []string{},
		NotPerformed: []string{"no change to Tetragon, its observation policies, the CNI, application images or cluster admission",
			"no cluster-admin grant; the agents get read-only RBAC (nodes get, pods list/watch, kube-system get)",
			"no deletion; removal is a separate command that deletes only objects whose UID this installation recorded"}}
	for _, pol := range f.Policies {
		var spec any
		json.Unmarshal(pol.Spec, &spec)
		if acts := enforcing(spec); len(acts) > 0 {
			return nil, fmt.Errorf("observation policy %s carries enforcement actions %v: Sentry relies on observation-only policies", pol.Name, acts)
		}
	}
	if len(f.Tetragon) == 0 {
		pl.Warnings = append(pl.Warnings, "no Tetragon DaemonSet (label app.kubernetes.io/name=tetragon) found: the kernel planes will report the export unreadable")
	}
	for _, t := range p.Targets {
		planes := nodePlanes(t.Planes)
		if len(planes) > 0 {
			kinds := kindsOf(planes)
			for _, n := range f.Nodes {
				pl.Sources = append(pl.Sources, Source{Target: t.Target, Producer: "sn-" + strings.ReplaceAll(n.UID, "-", "")[:12] + "-" + kindsTag(kinds),
					NodeUID: n.UID, NodeName: n.Name, Kinds: kinds, Secret: secretTokens})
			}
		}
		if p.Audit != nil && contains(t.Planes, contract.PlaneAudit) {
			kinds := kindsOf([]string{contract.PlaneAudit})
			pl.Sources = append(pl.Sources, Source{Target: t.Target, Producer: "sa-" + strings.TrimPrefix(f.Cluster, "kc_")[:12] + "-" + kindsTag(kinds), Kinds: kinds, Secret: secretAuditTokens})
		}
	}
	if len(f.Unselected) > 0 {
		pl.Warnings = append(pl.Warnings, fmt.Sprintf("nodes outside node_selector have no node agent and report no kernel, log or inventory coverage: %s", strings.Join(f.Unselected, ", ")))
	}
	pl.Secrets = []string{secretTokens, secretSpoolKey}
	if p.Audit != nil {
		pl.Secrets = append(pl.Secrets, secretAuditTokens, secretAuditKey)
	}
	in, err := readInputs(p, f)
	if err != nil {
		return nil, err
	}
	pl.Objects = render(p, in)
	for _, o := range pl.Objects {
		state, _, err := ownership(ctx, p, k, o.Path)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", o.Kind, o.Name, err)
		}
		pl.Facts.Ownership[o.Path] = state
		if state == "foreign" {
			return nil, fmt.Errorf("%s %s exists and is not owned by installation %s: refusing to adopt it", o.Kind, o.Name, p.Installation)
		}
	}
	pl.Digest = planDigest(pl)
	return pl, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// planDigest binds the plan's decisions (not its ownership snapshot, which
// apply changes).
func planDigest(pl *Plan) string {
	c := *pl
	c.Digest, c.Facts.Ownership = "", nil
	return digestOf(c)
}

// ErrDrift means the cluster or profile no longer yields the reviewed plan.
var ErrDrift = errors.New("the plan no longer matches the cluster and profile (drift): review a new plan")
