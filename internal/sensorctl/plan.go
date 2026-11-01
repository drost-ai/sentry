package sensorctl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
)

// PlanFormat identifies a sensor plan. Version 2 binds each object's
// ownership and UID, the source incarnations and the deletions.
const PlanFormat = "drost.sentry.sensor-plan.v2"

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
	// Secret holds the token of a cluster source (the audit agent's).
	Secret string `json:"secret,omitempty"`
	// Enrollment is the binding a node source's agent enrolls through:
	// its credential is issued only to a pod on its node, never
	// distributed.
	Enrollment string `json:"enrollment,omitempty"`
}

// Facts are what discovery found (read-only).
type Facts struct {
	// PlatformInstallation is the platform's installation ID (sealed
	// records name it), read from its capabilities.
	PlatformInstallation string   `json:"platform_installation"`
	Context              string   `json:"context"`
	Server               string   `json:"server"`
	Cluster              string   `json:"cluster"`
	KubeSystemUID        string   `json:"kube_system_uid"`
	APIServerVersion     string   `json:"apiserver_version"`
	Nodes                []Node   `json:"nodes"`
	Unselected           []string `json:"unselected_nodes"`
	Tetragon             []string `json:"tetragon"` // namespace/name image of each Tetragon DaemonSet
	Policies             []Policy `json:"policies"`
	// Ownership is each planned object's and Secret's state when the plan
	// was made, with its UID: apply refuses a plan whose objects were
	// created, replaced or deleted since.
	Ownership   map[string]Owner  `json:"ownership"`
	PodSecurity map[string]string `json:"pod_security,omitempty"`
	// ServiceAccountIssuer and ServiceAccountKeys are the cluster's
	// service-account token issuer and its public keys: the platform
	// verifies node agents' enrollment tokens with them.
	ServiceAccountIssuer string         `json:"service_account_issuer"`
	ServiceAccountKeys   []contract.JWK `json:"service_account_keys"`
}

// Owner is an object path's ownership: absent, or owned with its UID.
// Foreign, replaced and unrecorded objects refuse the plan.
type Owner struct {
	State string `json:"state"`
	UID   string `json:"uid,omitempty"`
}

// UnmarshalJSON also reads a v1 plan's ownership, a bare state string
// (absent, owned or foreign, without a UID): states written by earlier
// drostctl versions embed such plans.
func (o *Owner) UnmarshalJSON(data []byte) error {
	var state string
	if json.Unmarshal(data, &state) == nil {
		*o = Owner{State: state}
		return nil
	}
	type owner Owner
	var v owner
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*o = Owner(v)
	return nil
}

// Ownership states.
const (
	OwnerAbsent = "absent"
	OwnerOwned  = "owned"
)

// Plan is the reviewable plan: everything apply will do, bound by its
// digest (secret values are never part of it).
type Plan struct {
	Format        string   `json:"format"`
	Installation  string   `json:"installation"`
	ProfileDigest string   `json:"profile_digest"`
	Facts         Facts    `json:"facts"`
	Sources       []Source `json:"sources"`
	// Incarnations number each target's source set: removal retires a
	// set, and a reinstall registers the next one (retired producer names
	// are never reused).
	Incarnations map[string]int `json:"incarnations"`
	Secrets      []string       `json:"secrets"`
	Objects      []Object       `json:"objects"`
	// Deletes are recorded objects the profile no longer generates: apply
	// deletes them (UID-checked) and confirms they are gone.
	Deletes      []OwnedObject `json:"deletes"`
	Warnings     []string      `json:"warnings"`
	NotPerformed []string      `json:"not_performed"`
	Digest       string        `json:"digest"`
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
	f := &Facts{Context: k.Context, Server: k.Server, Ownership: map[string]Owner{}}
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
	// The service-account issuer and its keys (published to authenticated
	// clients by default).
	var oidc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := k.Get(ctx, "/.well-known/openid-configuration", &oidc); err != nil {
		return nil, fmt.Errorf("service-account issuer discovery: %w", err)
	}
	var jwks struct {
		Keys []contract.JWK `json:"keys"`
	}
	// The API server serves the key set only as application/jwk-set+json
	// (application/json is refused with 406).
	if err := k.doAccept(ctx, http.MethodGet, "/openid/v1/jwks", "", "application/jwk-set+json", nil, &jwks); err != nil {
		return nil, fmt.Errorf("service-account issuer keys: %w", err)
	}
	if oidc.Issuer == "" || len(jwks.Keys) == 0 {
		return nil, errors.New("the API server publishes no service-account issuer or keys: node agents cannot enroll")
	}
	f.ServiceAccountIssuer, f.ServiceAccountKeys = oidc.Issuer, jwks.Keys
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

func labelledOurs(p *Profile, m ObjectMeta) bool {
	return m.Labels["app.kubernetes.io/managed-by"] == "drostctl" && m.Labels["drost.ai/installation"] == p.Installation
}

// ownership classifies the object at path against the state's record of
// it (metadata only: a Secret's data is never read here). An object is
// owned only when it carries this installation's labels and is the very
// object the state recorded (same UID), or the one a recorded mutation of
// unknown outcome may have created. Anything else refuses: an object of
// another owner, a replacement of a recorded object, or one with this
// installation's labels the state never recorded.
func ownership(ctx context.Context, p *Profile, k *Kube, st *State, path string) (Owner, error) {
	var rec *OwnedObject
	if st != nil {
		rec = st.object(path)
	}
	m, err := k.GetMeta(ctx, path)
	if IsNotFound(err) {
		return Owner{State: OwnerAbsent}, nil
	}
	if err != nil {
		return Owner{}, err
	}
	switch {
	case !labelledOurs(p, m):
		return Owner{}, fmt.Errorf("exists and is not owned by installation %s: refusing to adopt it", p.Installation)
	case rec == nil:
		return Owner{}, fmt.Errorf("carries installation %s's labels but its state never recorded it (uid %s): refusing to adopt it; delete it or restore the state file", p.Installation, m.UID)
	case rec.OutcomeUnknown || rec.UID == m.UID:
		return Owner{State: OwnerOwned, UID: m.UID}, nil
	default:
		return Owner{}, fmt.Errorf("was replaced since it was recorded (uid %s, recorded %s): refusing to change an object this installation did not create", m.UID, rec.UID)
	}
}

// ErrContextDrift means the kubeconfig context reaches another cluster
// than the one the state was recorded on.
var ErrContextDrift = errors.New("the kubeconfig context reaches another cluster than the state's (context drift)")

func checkCluster(st *State, cluster string) error {
	if st != nil && st.Cluster != "" && st.Cluster != cluster {
		return fmt.Errorf("%w: state %s, context %s", ErrContextDrift, st.Cluster, cluster)
	}
	return nil
}

// sourceSuffix binds a producer name to everything that distinguishes its
// source: the installation, the cluster incarnation, the target, the
// scope (node or cluster audit), the record kinds (a source's bounds are
// immutable) and the target's incarnation. Producer names double as the
// sensor principals' global names and the Secret keys, so two targets,
// installations or incarnations never share one.
func sourceSuffix(installation, cluster, target, scope string, kinds []string, incarnation int) string {
	h := sha256.New()
	for _, f := range []string{"drost.sentry.sensor-source.v2", installation, cluster, target, scope, strings.Join(kinds, ","), strconv.Itoa(incarnation)} {
		fmt.Fprintf(h, "%d:%s", len(f), f)
	}
	return hex.EncodeToString(h.Sum(nil))[:10]
}

// nodeProducer and auditProducer are the producer templates the agents
// expand ({node}: the node UID's first 12 hex digits; {cluster}: the
// cluster incarnation's).
func nodeProducer(suffix string) string  { return "sn-{node}-" + suffix }
func auditProducer(suffix string) string { return "sa-{cluster}-" + suffix }

func expandProducer(tmpl, nodeUID, cluster string) string {
	if nodeUID != "" {
		tmpl = strings.ReplaceAll(tmpl, "{node}", strings.ReplaceAll(nodeUID, "-", "")[:12])
	}
	return strings.ReplaceAll(tmpl, "{cluster}", strings.TrimPrefix(cluster, "kc_")[:12])
}

// planSources lists a target's sources for an incarnation.
func planSources(p *Profile, f *Facts, target string, targetPlanes []string, incarnation int) []Source {
	var out []Source
	if planes := nodePlanes(targetPlanes); len(planes) > 0 {
		kinds := kindsOf(planes)
		tmpl := nodeProducer(sourceSuffix(p.Installation, f.Cluster, target, "node", kinds, incarnation))
		for _, n := range f.Nodes {
			out = append(out, Source{Target: target, Producer: expandProducer(tmpl, n.UID, f.Cluster), NodeUID: n.UID, NodeName: n.Name, Kinds: kinds, Enrollment: p.Installation})
		}
	}
	if p.Audit != nil && contains(targetPlanes, contract.PlaneAudit) {
		kinds := kindsOf([]string{contract.PlaneAudit})
		tmpl := auditProducer(sourceSuffix(p.Installation, f.Cluster, target, "audit", kinds, incarnation))
		out = append(out, Source{Target: target, Producer: expandProducer(tmpl, "", f.Cluster), Kinds: kinds, Secret: secretAuditTokens})
	}
	return out
}

// maxIncarnation bounds the search for a target's next incarnation.
const maxIncarnation = 1000

// incarnation is the first incarnation of a target none of whose
// producer names the platform has retired: re-applying an installation
// keeps its incarnation; a reinstall after removal takes the next one.
func incarnation(ctx context.Context, admin interface {
	Do(ctx context.Context, method, path string, body, out any) error
}, p *Profile, f *Facts, target string, planes []string) (int, error) {
	var list contract.SensorSourceList
	if err := admin.Do(ctx, "GET", "/v1/admin/sensor-sources?target="+url.QueryEscape(target), nil, &list); err != nil {
		return 0, fmt.Errorf("sensor sources of %s: %w", target, err)
	}
	retired := map[string]bool{}
	for _, s := range list.Sources {
		if s.RetiredAt != nil {
			retired[s.Producer] = true
		}
	}
	for n := 1; n <= maxIncarnation; n++ {
		free := true
		for _, s := range planSources(p, f, target, planes, n) {
			if retired[s.Producer] {
				free = false
				break
			}
		}
		if free {
			return n, nil
		}
	}
	return 0, fmt.Errorf("target %s: no free source incarnation below %d", target, maxIncarnation)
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
	st, err := LoadState(p)
	if err != nil {
		return nil, err
	}
	if err := checkCluster(st, f.Cluster); err != nil {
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
	pl := &Plan{Format: PlanFormat, Installation: p.Installation, ProfileDigest: digestOf(p), Facts: *f, Incarnations: map[string]int{}, Deletes: []OwnedObject{}, Warnings: []string{},
		NotPerformed: []string{"no change to Tetragon, its observation policies, the CNI, application images or cluster admission",
			"no cluster-admin grant; the agents get read-only RBAC (nodes get, pods list/watch, kube-system get)",
			"no deletion except the recorded objects listed under deletes; removal is a separate command, and it keeps the namespace"}}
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
		n, err := incarnation(ctx, admin, p, f, t.Target, t.Planes)
		if err != nil {
			return nil, err
		}
		pl.Incarnations[t.Target] = n
		pl.Sources = append(pl.Sources, planSources(p, f, t.Target, t.Planes, n)...)
	}
	if len(f.Unselected) > 0 {
		pl.Warnings = append(pl.Warnings, fmt.Sprintf("nodes outside node_selector have no node agent and report no kernel, log or inventory coverage: %s", strings.Join(f.Unselected, ", ")))
	}
	pl.Secrets = []string{secretSpoolKey}
	if p.Audit != nil {
		pl.Secrets = append(pl.Secrets, secretAuditTokens, secretAuditKey)
	}
	in, err := readInputs(p, f)
	if err != nil {
		return nil, err
	}
	in.Cluster, in.Incarnations = f.Cluster, pl.Incarnations
	pl.Objects = render(p, in)
	planned := map[string]bool{}
	classify := func(kind, name, path string) error {
		planned[path] = true
		o, err := ownership(ctx, p, k, st, path)
		if err != nil {
			return fmt.Errorf("%s %s %w", kind, name, err)
		}
		pl.Facts.Ownership[path] = o
		return nil
	}
	for _, o := range pl.Objects {
		if err := classify(o.Kind, o.Name, o.Path); err != nil {
			return nil, err
		}
	}
	for _, name := range pl.Secrets {
		if err := classify("Secret", name, secretPath(p, name)); err != nil {
			return nil, err
		}
	}
	// Recorded objects the profile no longer generates (a dropped audit
	// agent, a changed namespace's contents) are deleted by apply; the
	// namespace itself is never deleted, nor a spool key (the nodes keep
	// the spools sealed with it).
	if st != nil {
		for _, o := range st.Objects {
			if !planned[o.Path] && o.Kind != "Namespace" && !spoolKeySecret(o) {
				pl.Deletes = append(pl.Deletes, o)
			}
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

// planDigest binds the whole plan, including each object's ownership and
// UID: an object created, replaced or deleted since the review changes it.
func planDigest(pl *Plan) string {
	c := *pl
	c.Digest = ""
	return digestOf(c)
}

// ErrDrift means the cluster or profile no longer yields the reviewed plan.
var ErrDrift = errors.New("the plan no longer matches the cluster and profile (drift): review a new plan")
