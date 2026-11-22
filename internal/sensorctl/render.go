package sensorctl

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/sensor/keyinit"
)

// The agent configuration drostctl writes (the sentry-sensor
// drost.sentry.sensor-agent-config.v1 document). drostctl must not link the
// agent (its spool would bring the evidence store's engine into the
// administration tool), so these mirror its JSON; TestRenderedAgentConfigs
// loads every rendered document with the agent's own LoadConfig.
const agentConfigFormat = "drost.sentry.sensor-agent-config.v1"

type agentTarget struct {
	Target             string   `json:"target"`
	Producer           string   `json:"producer"`
	TokenFile          string   `json:"token_file,omitempty"`
	Namespaces         []string `json:"namespaces"`
	Planes             []string `json:"planes"`
	AuditClusterScoped bool     `json:"audit_cluster_scoped,omitempty"`
}

type agentTetragon struct {
	ExportFile   string            `json:"export_file"`
	MetricsURL   string            `json:"metrics_url,omitempty"`
	Version      string            `json:"version"`
	PolicyFiles  []string          `json:"policy_files,omitempty"`
	PolicyPlanes map[string]string `json:"policy_planes,omitempty"`
}

type agentCRI struct {
	PodLogRoot string `json:"pod_log_root"`
}

type agentAudit struct {
	LogFile          string           `json:"log_file,omitempty"`
	CloudWatch       *agentCloudWatch `json:"cloudwatch,omitempty"`
	PolicyFile       string           `json:"policy_file,omitempty"`
	OmitStages       []string         `json:"omit_stages,omitempty"`
	APIServerVersion string           `json:"apiserver_version"`
}

type agentCloudWatch struct {
	Region               string  `json:"region"`
	LogGroup             string  `json:"log_group"`
	StreamPrefix         string  `json:"stream_prefix,omitempty"`
	Endpoint             string  `json:"endpoint,omitempty"`
	Credentials          string  `json:"credentials"`
	PollSeconds          int     `json:"poll_seconds,omitempty"`
	OverlapSeconds       int     `json:"overlap_seconds,omitempty"`
	MaxRequestsPerSecond float64 `json:"max_requests_per_second,omitempty"`
}

type agentEnrollment struct {
	Binding   string `json:"binding"`
	TokenFile string `json:"token_file"`
}

type agentConfig struct {
	Format               string           `json:"format"`
	Scope                string           `json:"scope,omitempty"`
	Revision             int              `json:"revision"`
	Installation         string           `json:"installation"`
	PlatformURL          string           `json:"platform_url"`
	PlatformCAFile       string           `json:"platform_ca_file,omitempty"`
	StateDir             string           `json:"state_dir"`
	SpoolKeyFile         string           `json:"spool_key_file"`
	SpoolMaxBytes        int64            `json:"spool_max_bytes"`
	Targets              []agentTarget    `json:"targets"`
	Tetragon             *agentTetragon   `json:"tetragon,omitempty"`
	CRI                  *agentCRI        `json:"cri,omitempty"`
	Audit                *agentAudit      `json:"audit,omitempty"`
	Enrollment           *agentEnrollment `json:"enrollment,omitempty"`
	ProbeDir             string           `json:"probe_dir,omitempty"`
	ProbeIntervalSeconds int              `json:"probe_interval_seconds,omitempty"`
}

// Object is one Kubernetes object drostctl owns: its API path and body.
type Object struct {
	Kind      string         `json:"kind"`
	Namespace string         `json:"namespace,omitempty"`
	Name      string         `json:"name"`
	Path      string         `json:"path"`
	Body      map[string]any `json:"body"`
}

// Paths inside the agent containers. sensorCommand is the agent in the
// release's sensor image (binaries under /sentry, no entrypoint).
const (
	sensorCommand = "/sentry/sentry-sensor"
	confDir       = "/etc/drost-sentry/sensor"
	tokenDir      = "/etc/drost-sentry/sensor-tokens"
	// enrollDir holds the node agent's projected service-account token.
	enrollDir = "/var/run/secrets/drost-sentry"
	// nodeServiceAccount is the node agents' service account (the
	// enrollment binding names it).
	nodeServiceAccount = "sentry-sensor"
	keyDir             = keyinit.PrivateDir
	stateDir           = keyinit.StateDir
	nodeHostDir        = "/var/lib/drost-sentry/sensor-%s" // per installation on the node
)

// Secret names (created at apply, never in a plan). sentry-sensor-tokens
// held every node's token before node agents enrolled; an apply deletes it
// from installations that recorded it.
const (
	secretTokens      = "sentry-sensor-tokens"
	secretSpoolKey    = "sentry-sensor-spool-key"
	secretAuditTokens = "sentry-sensor-audit-token"
	secretAuditKey    = "sentry-sensor-audit-spool-key"
)

// kindsOf returns the record kinds a target's node or audit planes
// produce, with gaps and heartbeats.
func kindsOf(planes []string) []string {
	set := map[string]bool{contract.SensorGap: true, contract.SensorHeartbeat: true}
	for _, p := range planes {
		switch p {
		case contract.PlaneProcess:
			set[contract.SensorProcessExec], set[contract.SensorProcessExit] = true, true
		case contract.PlaneFile:
			set[contract.SensorFileAccess] = true
		case contract.PlaneFlow:
			set[contract.SensorSocket] = true
		case contract.PlaneLog:
			set[contract.SensorLogFragment], set[contract.SensorLogRecord] = true, true
		case contract.PlaneInventory:
			set[contract.SensorInventory] = true
		case contract.PlaneAudit:
			set[contract.SensorAudit] = true
		}
	}
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func labels(p *Profile, name string) map[string]any {
	return map[string]any{"app.kubernetes.io/name": name, "app.kubernetes.io/managed-by": "drostctl", "drost.ai/installation": p.Installation}
}

func meta(p *Profile, name, ns, app string) map[string]any {
	m := map[string]any{"name": name, "labels": labels(p, app)}
	if ns != "" {
		m["namespace"] = ns
	}
	return m
}

func digestOf(v any) string {
	data, _ := json.Marshal(v)
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// Policy is an observation policy in force, as read from the cluster.
type Policy struct {
	Name  string          `json:"name"`
	Plane string          `json:"plane"`
	Spec  json.RawMessage `json:"spec"`
}

// renderInput is what rendering reads besides the profile: the
// observation policies in force, the platform CA and the audit policy.
type renderInput struct {
	Policies    []Policy
	PlatformCA  []byte
	AuditPolicy []byte
	// PlatformInstallation is the platform's installation ID, which the
	// agents' sealed records must name (not the profile's installation,
	// which names drostctl's objects).
	PlatformInstallation string
	// Cluster and Incarnations name the sources (sourceSuffix).
	Cluster      string
	Incarnations map[string]int
}

// render generates the owned objects from the profile and its inputs.
// Secrets are not objects of the plan.
func render(p *Profile, in renderInput) []Object {
	policies, platformCA := in.Policies, in.PlatformCA
	ns := p.Namespace
	var objs []Object
	add := func(kind, namespace, name, apiPath string, body map[string]any) {
		objs = append(objs, Object{Kind: kind, Namespace: namespace, Name: name, Path: apiPath, Body: body})
	}
	add("Namespace", "", ns, "/api/v1/namespaces/"+ns, map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": meta(p, ns, "", "drost-sentry-sensor")})

	hostState := strings.Replace(nodeHostDir, "%s", p.Installation, 1)
	common := func(cfg *agentConfig) {
		cfg.Format, cfg.Revision, cfg.Installation, cfg.PlatformURL = agentConfigFormat, 1, in.PlatformInstallation, p.Platform.URL
		cfg.StateDir, cfg.SpoolKeyFile, cfg.SpoolMaxBytes = stateDir, keyDir+"/spool.key", 256<<20
		if len(platformCA) > 0 {
			cfg.PlatformCAFile = confDir + "/platform-ca.pem"
		}
	}
	podSec := map[string]any{"seccompProfile": map[string]any{"type": "RuntimeDefault"}}
	ctrSec := map[string]any{"runAsUser": 0, "runAsGroup": 0, "runAsNonRoot": false, "readOnlyRootFilesystem": true, "allowPrivilegeEscalation": false,
		"privileged": false, "capabilities": map[string]any{"drop": []string{"ALL"}}}
	resources := map[string]any{"requests": map[string]any{"cpu": "50m", "memory": "64Mi"}, "limits": map[string]any{"cpu": "500m", "memory": "256Mi"}}
	// The Go runtime collects harder near this soft limit, below the
	// container's 256Mi, instead of growing into the kernel's OOM kill.
	memLimit := map[string]any{"name": "GOMEMLIMIT", "value": "200MiB"}
	controlPlane := []map[string]any{{"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "NoSchedule"}}
	secretVol := func(name, secret string) map[string]any {
		return map[string]any{"name": name, "secret": map[string]any{"secretName": secret, "defaultMode": 0o400}}
	}

	// The node agent.
	var nodeTargets []agentTarget
	for _, t := range p.Targets {
		planes := nodePlanes(t.Planes)
		if len(planes) == 0 {
			continue
		}
		prod := nodeProducer(sourceSuffix(p.Installation, in.Cluster, t.Target, "node", kindsOf(planes), in.Incarnations[t.Target]))
		nodeTargets = append(nodeTargets, agentTarget{Target: t.Target, Producer: prod, Namespaces: t.Namespaces, Planes: planes})
	}
	if len(nodeTargets) > 0 {
		// The node agent holds no credential file: it enrolls with its
		// pod's projected service-account token.
		cfg := &agentConfig{Targets: nodeTargets, Enrollment: &agentEnrollment{Binding: p.Installation, TokenFile: enrollDir + "/token"}}
		common(cfg)
		cfg.Tetragon = &agentTetragon{ExportFile: path.Join(p.Tetragon.ExportDir, "tetragon.log"), MetricsURL: "http://{host_ip}:" + strconv.Itoa(p.Tetragon.MetricsPort) + "/metrics",
			Version: p.Tetragon.Version, PolicyPlanes: p.Tetragon.Policies}
		data := map[string]any{}
		for _, pol := range policies {
			name := "policy-" + pol.Name + ".json"
			cfg.Tetragon.PolicyFiles = append(cfg.Tetragon.PolicyFiles, confDir+"/"+name)
			data[name] = string(pol.Spec)
		}
		if p.PodLogRoot != "" {
			cfg.CRI = &agentCRI{PodLogRoot: p.PodLogRoot}
		}
		if p.Tetragon.FileProbeDir != "" {
			cfg.ProbeDir = p.Tetragon.FileProbeDir
		}
		cfgJSON, _ := json.MarshalIndent(cfg, "", "  ")
		data["agent.json"] = string(cfgJSON)
		if len(platformCA) > 0 {
			data["platform-ca.pem"] = string(platformCA)
		}
		role := "drost-sentry-sensor-" + p.Installation
		add("ServiceAccount", ns, "sentry-sensor", "/api/v1/namespaces/"+ns+"/serviceaccounts/sentry-sensor",
			map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta(p, "sentry-sensor", ns, "drost-sentry-sensor")})
		add("ClusterRole", "", role, "/apis/rbac.authorization.k8s.io/v1/clusterroles/"+role, map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
			"metadata": meta(p, role, "", "drost-sentry-sensor"), "rules": []map[string]any{
				{"apiGroups": []string{""}, "resources": []string{"nodes"}, "verbs": []string{"get"}},
				{"apiGroups": []string{""}, "resources": []string{"pods"}, "verbs": []string{"list", "watch"}},
				{"apiGroups": []string{""}, "resources": []string{"namespaces"}, "resourceNames": []string{"kube-system"}, "verbs": []string{"get"}}}})
		add("ClusterRoleBinding", "", role, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/"+role, map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
			"metadata": meta(p, role, "", "drost-sentry-sensor"), "roleRef": map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
			"subjects": []map[string]any{{"kind": "ServiceAccount", "name": "sentry-sensor", "namespace": ns}}})
		add("ConfigMap", ns, "sentry-sensor-config", "/api/v1/namespaces/"+ns+"/configmaps/sentry-sensor-config",
			map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta(p, "sentry-sensor-config", ns, "drost-sentry-sensor"), "data": data})
		mounts := []map[string]any{
			{"name": "tetragon-export", "mountPath": p.Tetragon.ExportDir, "readOnly": true},
			{"name": "state", "mountPath": stateDir},
			{"name": "config", "mountPath": confDir, "readOnly": true},
			{"name": "enrollment", "mountPath": enrollDir, "readOnly": true},
			{"name": "spool-key", "mountPath": keyDir, "readOnly": true}}
		vols := []map[string]any{
			{"name": "tetragon-export", "hostPath": map[string]any{"path": p.Tetragon.ExportDir, "type": "Directory"}},
			{"name": "state", "hostPath": map[string]any{"path": hostState, "type": "DirectoryOrCreate"}},
			{"name": "config", "configMap": map[string]any{"name": "sentry-sensor-config", "defaultMode": 0o444}},
			// A token bound to the pod and naming its node, for the
			// platform's audience only; the kubelet renews it.
			{"name": "enrollment", "projected": map[string]any{"defaultMode": 0o400, "sources": []map[string]any{
				{"serviceAccountToken": map[string]any{"audience": contract.SensorEnrollmentAudience, "expirationSeconds": 600, "path": "token"}}}}},
			secretVol("spool-key", secretSpoolKey)}
		if p.PodLogRoot != "" {
			mounts = append(mounts, map[string]any{"name": "pod-logs", "mountPath": p.PodLogRoot, "readOnly": true})
			vols = append(vols, map[string]any{"name": "pod-logs", "hostPath": map[string]any{"path": p.PodLogRoot, "type": "Directory"}})
		}
		if p.Tetragon.FileProbeDir != "" {
			mounts = append(mounts, map[string]any{"name": "probe", "mountPath": p.Tetragon.FileProbeDir})
			vols = append(vols, map[string]any{"name": "probe", "emptyDir": map[string]any{"sizeLimit": "1Mi"}})
		}
		podSpec := map[string]any{"serviceAccountName": "sentry-sensor", "automountServiceAccountToken": true, "hostNetwork": false, "hostPID": false,
			"priorityClassName": "system-node-critical", "tolerations": controlPlane, "securityContext": podSec,
			"containers": []map[string]any{{"name": "sensor", "image": p.Image.Reference, "imagePullPolicy": p.Image.PullPolicy,
				"command": []string{sensorCommand}, "args": []string{"-config", confDir + "/agent.json"},
				"env": []map[string]any{
					{"name": "NODE_NAME", "valueFrom": map[string]any{"fieldRef": map[string]any{"fieldPath": "spec.nodeName"}}},
					{"name": "HOST_IP", "valueFrom": map[string]any{"fieldRef": map[string]any{"fieldPath": "status.hostIP"}}},
					{"name": "POD_UID", "valueFrom": map[string]any{"fieldRef": map[string]any{"fieldPath": "metadata.uid"}}}, memLimit},
				"securityContext": ctrSec, "resources": resources, "volumeMounts": mounts}},
			"volumes": vols}
		if len(p.NodeSelector) > 0 {
			podSpec["nodeSelector"] = p.NodeSelector
		}
		add("DaemonSet", ns, "sentry-sensor", "/apis/apps/v1/namespaces/"+ns+"/daemonsets/sentry-sensor", map[string]any{"apiVersion": "apps/v1", "kind": "DaemonSet",
			"metadata": meta(p, "sentry-sensor", ns, "drost-sentry-sensor"),
			"spec": map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "drost-sentry-sensor", "drost.ai/installation": p.Installation}},
				"updateStrategy": map[string]any{"type": "RollingUpdate", "rollingUpdate": map[string]any{"maxUnavailable": 1}},
				"template": map[string]any{"metadata": map[string]any{"labels": labels(p, "drost-sentry-sensor"), "annotations": map[string]any{"drost.ai/config-sha256": digestOf(data)}},
					"spec": podSpec}}})
	}

	// The cluster-scoped audit agent.
	if a := p.Audit; a != nil {
		var auditTargets []agentTarget
		for _, t := range p.Targets {
			if !slices.Contains(t.Planes, contract.PlaneAudit) {
				continue
			}
			nss := t.AuditNamespaces
			if len(nss) == 0 {
				nss = t.Namespaces
			}
			prod := auditProducer(sourceSuffix(p.Installation, in.Cluster, t.Target, "audit", kindsOf([]string{contract.PlaneAudit}), in.Incarnations[t.Target]))
			auditTargets = append(auditTargets, agentTarget{Target: t.Target, Producer: prod, TokenFile: tokenDir + "/token-" + prod, Namespaces: nss,
				Planes: []string{contract.PlaneAudit}, AuditClusterScoped: t.AuditClusterScoped})
		}
		if len(auditTargets) > 0 {
			cfg := &agentConfig{Scope: "cluster", Targets: auditTargets, ProbeIntervalSeconds: 30}
			common(cfg)
			cw := a.CloudWatch
			data := map[string]any{}
			if cw == nil {
				cfg.Audit = &agentAudit{LogFile: path.Join(a.LogDir, a.LogFile), PolicyFile: confDir + "/audit-policy.yaml", OmitStages: a.OmitStages, APIServerVersion: a.APIServerVersion}
				data["audit-policy.yaml"] = string(in.AuditPolicy)
			} else {
				// EKS: the provider's group, read with the role granted to
				// the service account; no host access at all.
				cfg.Audit = &agentAudit{OmitStages: a.OmitStages, APIServerVersion: a.APIServerVersion, CloudWatch: &agentCloudWatch{Region: cw.Region, LogGroup: cw.LogGroup,
					StreamPrefix: cw.StreamPrefix, Endpoint: cw.Endpoint, Credentials: cw.Credentials, PollSeconds: cw.PollSeconds, OverlapSeconds: cw.OverlapSeconds, MaxRequestsPerSecond: cw.MaxRequestsPerSecond}}
			}
			cfgJSON, _ := json.MarshalIndent(cfg, "", "  ")
			data["agent.json"] = string(cfgJSON)
			if len(platformCA) > 0 {
				data["platform-ca.pem"] = string(platformCA)
			}
			role := "drost-sentry-sensor-audit-" + p.Installation
			saMeta := meta(p, "sentry-sensor-audit", ns, "drost-sentry-sensor-audit")
			if cw != nil && cw.Credentials == "web_identity" {
				saMeta["annotations"] = map[string]any{"eks.amazonaws.com/role-arn": cw.RoleARN}
			}
			add("ServiceAccount", ns, "sentry-sensor-audit", "/api/v1/namespaces/"+ns+"/serviceaccounts/sentry-sensor-audit",
				map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": saMeta})
			add("ClusterRole", "", role, "/apis/rbac.authorization.k8s.io/v1/clusterroles/"+role, map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
				"metadata": meta(p, role, "", "drost-sentry-sensor-audit"), "rules": []map[string]any{
					{"apiGroups": []string{""}, "resources": []string{"namespaces"}, "resourceNames": []string{"kube-system"}, "verbs": []string{"get"}}}})
			add("ClusterRoleBinding", "", role, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/"+role, map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
				"metadata": meta(p, role, "", "drost-sentry-sensor-audit"), "roleRef": map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
				"subjects": []map[string]any{{"kind": "ServiceAccount", "name": "sentry-sensor-audit", "namespace": ns}}})
			add("ConfigMap", ns, "sentry-sensor-audit-config", "/api/v1/namespaces/"+ns+"/configmaps/sentry-sensor-audit-config",
				map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta(p, "sentry-sensor-audit-config", ns, "drost-sentry-sensor-audit"), "data": data})
			auditSpec := map[string]any{"serviceAccountName": "sentry-sensor-audit", "automountServiceAccountToken": true, "hostNetwork": false, "hostPID": false,
				"nodeSelector": a.NodeSelector, "tolerations": controlPlane, "securityContext": podSec}
			const projectedKey = "spool-key"
			auditKeyMount := map[string]any{"name": projectedKey, "mountPath": keyDir, "readOnly": true}
			auditCtr := map[string]any{"name": "audit", "image": p.Image.Reference, "imagePullPolicy": p.Image.PullPolicy,
				"command": []string{sensorCommand}, "args": []string{"-config", confDir + "/agent.json"}, "env": []map[string]any{memLimit}, "securityContext": ctrSec, "resources": resources,
				"volumeMounts": []map[string]any{
					{"name": "audit-log", "mountPath": a.LogDir, "readOnly": true},
					{"name": "state", "mountPath": stateDir},
					{"name": "config", "mountPath": confDir, "readOnly": true},
					{"name": "tokens", "mountPath": tokenDir, "readOnly": true},
					auditKeyMount}}
			auditVols := []map[string]any{
				{"name": "audit-log", "hostPath": map[string]any{"path": a.LogDir, "type": "Directory"}},
				{"name": "state", "hostPath": map[string]any{"path": hostState + "-audit", "type": "DirectoryOrCreate"}},
				{"name": "config", "configMap": map[string]any{"name": "sentry-sensor-audit-config", "defaultMode": 0o444}},
				secretVol("tokens", secretAuditTokens), secretVol(projectedKey, secretAuditKey)}
			if cw != nil {
				// Non-root, no host path for the log; the spool on the claim
				// (or, pinned by node_selector, on its node).
				auditSpec["securityContext"] = map[string]any{"seccompProfile": map[string]any{"type": "RuntimeDefault"}, "runAsNonRoot": true,
					"runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532, "fsGroupChangePolicy": "OnRootMismatch"}
				delete(auditSpec, "tolerations")
				if len(a.NodeSelector) == 0 {
					delete(auditSpec, "nodeSelector")
				}
				auditCtr["securityContext"] = map[string]any{"runAsNonRoot": true, "readOnlyRootFilesystem": true, "allowPrivilegeEscalation": false,
					"privileged": false, "capabilities": map[string]any{"drop": []string{"ALL"}}}
				auditCtr["volumeMounts"] = auditCtr["volumeMounts"].([]map[string]any)[1:]
				state := map[string]any{"name": "state", "hostPath": map[string]any{"path": hostState + "-audit", "type": "DirectoryOrCreate"}}
				if cw.StateClaim != "" {
					state = map[string]any{"name": "state", "persistentVolumeClaim": map[string]any{"claimName": cw.StateClaim}}
				}
				readable := func(name, secret string) map[string]any {
					return map[string]any{"name": name, "secret": map[string]any{"secretName": secret, "defaultMode": 0o440}}
				}
				// The kubelet makes the source Secret group-readable for this
				// Pod's fsGroup. Only the non-root init sees that mount. It
				// validates and stages the same key on tmpfs with mode 0600.
				// Keep the Secret's old volume name for upgrades: server-side
				// apply merges volumes by name and may keep the create
				// manager's existing Secret field.
				const privateKey = "private-spool-key"
				auditKeyMount["name"] = privateKey
				auditVols = []map[string]any{state, auditVols[2], readable("tokens", secretAuditTokens),
					readable(projectedKey, secretAuditKey),
					{"name": privateKey, "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "1Mi"}}}
				auditSpec["initContainers"] = []map[string]any{{
					"name": "prepare-spool-key", "image": p.Image.Reference, "imagePullPolicy": p.Image.PullPolicy,
					"command": []string{sensorCommand}, "args": []string{keyinit.Argument},
					"securityContext": auditCtr["securityContext"],
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "5m", "memory": "8Mi"},
						"limits":   map[string]any{"cpu": "30m", "memory": "32Mi"}},
					"volumeMounts": []map[string]any{
						{"name": projectedKey, "mountPath": keyinit.ProjectionDir, "readOnly": true},
						{"name": privateKey, "mountPath": keyDir},
						{"name": "state", "mountPath": stateDir},
					},
				}}
			}
			auditSpec["containers"] = []map[string]any{auditCtr}
			auditSpec["volumes"] = auditVols
			add("Deployment", ns, "sentry-sensor-audit", "/apis/apps/v1/namespaces/"+ns+"/deployments/sentry-sensor-audit", map[string]any{"apiVersion": "apps/v1", "kind": "Deployment",
				"metadata": meta(p, "sentry-sensor-audit", ns, "drost-sentry-sensor-audit"),
				"spec": map[string]any{"replicas": 1, "strategy": map[string]any{"type": "Recreate"},
					"selector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "drost-sentry-sensor-audit", "drost.ai/installation": p.Installation}},
					"template": map[string]any{"metadata": map[string]any{"labels": labels(p, "drost-sentry-sensor-audit"), "annotations": map[string]any{"drost.ai/config-sha256": digestOf(data)}},
						"spec": auditSpec}}})
		}
	}
	return objs
}
