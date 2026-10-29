package sensorctl

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// StateFormat identifies the local record of an applied installation.
const StateFormat = "drost.sentry.sensor-state.v1"

// OwnedObject is an object an apply created or updated.
type OwnedObject struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	UID       string `json:"uid"`
}

// OwnedProducer is a sensor source and its credential.
type OwnedProducer struct {
	Source
	PrincipalID string `json:"principal_id"`
}

// State is the local record of what this installation owns (no secret
// values).
type State struct {
	Format       string    `json:"format"`
	Installation string    `json:"installation"`
	Cluster      string    `json:"cluster"`
	PlanDigest   string    `json:"plan_digest"`
	AppliedAt    time.Time `json:"applied_at"`
	// ChangedAt is the last apply or rotation: verification accepts only
	// evidence the agents produced after it.
	ChangedAt time.Time       `json:"changed_at"`
	Objects   []OwnedObject   `json:"objects"`
	Producers []OwnedProducer `json:"producers"`
	// Previous is the plan applied before this one (for rollback).
	Previous *Plan `json:"previous,omitempty"`
	Current  *Plan `json:"current,omitempty"`
}

// LoadState reads the state file (nil when absent).
func LoadState(p *Profile) (*State, error) {
	data, err := os.ReadFile(p.Path(p.StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func saveState(p *Profile, s *State) error {
	data, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	path := p.Path(p.StateFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Platform returns admin and verify clients for the profile's platform.
func Platform(p *Profile) (admin, verify *apiclient.Client, err error) {
	tr := &http.Transport{Proxy: nil}
	if p.Platform.CAFile != "" {
		pem, err := os.ReadFile(p.Path(p.Platform.CAFile))
		if err != nil {
			return nil, nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, nil, errors.New("platform CA holds no certificate")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	read := func(f string) (string, error) {
		info, err := os.Stat(p.Path(f))
		if err != nil {
			return "", err
		}
		if info.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("token file %s must be owner-only", f)
		}
		data, err := os.ReadFile(p.Path(f))
		return strings.TrimSpace(string(data)), err
	}
	at, err := read(p.Platform.AdminTokenFile)
	if err != nil {
		return nil, nil, err
	}
	vt, err := read(p.Platform.VerifyTokenFile)
	if err != nil {
		return nil, nil, err
	}
	url := strings.TrimSuffix(p.Platform.URL, "/")
	return apiclient.New(url, at, tr), apiclient.New(url, vt, tr), nil
}

// newSpoolKey returns a spool key file's content (kept only in a Secret).
func newSpoolKey() (string, error) {
	data, _, err := seal.NewKeyFileBytes("sensor-spool")
	return string(data) + "\n", err
}

// secretData reads an owned Secret's data (decoded).
func secretData(ctx context.Context, k *Kube, ns, name string) (map[string]string, error) {
	var s struct {
		Data map[string]string `json:"data"`
	}
	err := k.Get(ctx, "/api/v1/namespaces/"+ns+"/secrets/"+name, &s)
	if IsNotFound(err) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for key, v := range s.Data {
		d, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, err
		}
		out[key] = string(d)
	}
	return out, nil
}

func secretObject(p *Profile, name string, data map[string]string) Object {
	enc := map[string]any{}
	for k, v := range data {
		enc[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	return Object{Kind: "Secret", Namespace: p.Namespace, Name: name, Path: "/api/v1/namespaces/" + p.Namespace + "/secrets/" + name,
		Body: map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": meta(p, name, p.Namespace, "drost-sentry-sensor"), "data": enc}}
}

// Report is what a lifecycle command did, for the operator (no secrets).
type Report struct {
	Steps []string `json:"steps"`
	OK    bool     `json:"ok"`
}

func (r *Report) step(format string, a ...any) { r.Steps = append(r.Steps, fmt.Sprintf(format, a...)) }

// Apply carries out a reviewed plan: it refuses drift, registers the
// sources, issues missing sensor credentials into the Secrets (tokens are
// never written to disk), creates spool keys once, applies the objects,
// retires sources the plan dropped and records what it owns.
func Apply(ctx context.Context, p *Profile, k *Kube, reviewed *Plan) (*Report, error) {
	r := &Report{}
	now, err := BuildPlan(ctx, p, k)
	if err != nil {
		return r, err
	}
	if now.Digest != reviewed.Digest {
		return r, ErrDrift
	}
	admin, _, err := Platform(p)
	if err != nil {
		return r, err
	}
	prev, err := LoadState(p)
	if err != nil {
		return r, err
	}
	if prev != nil && prev.Cluster != now.Facts.Cluster {
		return r, fmt.Errorf("the state file belongs to cluster %s, this is %s", prev.Cluster, now.Facts.Cluster)
	}
	st := &State{Format: StateFormat, Installation: p.Installation, Cluster: now.Facts.Cluster, PlanDigest: now.Digest, Current: now}
	if prev != nil {
		st.Previous = prev.Current
		if prev.PlanDigest == now.Digest {
			st.Previous = prev.Previous
		}
	}
	// The namespace first (Secrets live in it).
	applyObj := func(o Object) error {
		out, err := k.Apply(ctx, o.Path, o.Body)
		if err != nil {
			return fmt.Errorf("%s %s: %w", o.Kind, o.Name, err)
		}
		uid, _ := out["metadata"].(map[string]any)["uid"].(string)
		st.Objects = append(st.Objects, OwnedObject{Kind: o.Kind, Namespace: o.Namespace, Name: o.Name, Path: o.Path, UID: uid})
		r.step("applied %s %s (uid %s)", o.Kind, o.Name, uid)
		return nil
	}
	if err := applyObj(now.Objects[0]); err != nil {
		return r, err
	}
	// Sources and credentials.
	var principals contract.PrincipalList
	if err := admin.Do(ctx, "GET", "/v1/admin/principals", nil, &principals); err != nil {
		return r, fmt.Errorf("platform principals: %w", err)
	}
	byName := map[string]contract.Principal{}
	for _, pr := range principals.Principals {
		byName[pr.Name] = pr
	}
	tokens := map[string]map[string]string{}
	for _, name := range []string{secretTokens, secretAuditTokens} {
		if tokens[name], err = secretData(ctx, k, p.Namespace, name); err != nil {
			return r, err
		}
	}
	for _, s := range now.Sources {
		req := contract.SensorSourceRequest{Target: s.Target, Producer: s.Producer, Cluster: now.Facts.Cluster, NodeUID: s.NodeUID, NodeName: s.NodeName, Kinds: s.Kinds}
		if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", req, nil); err != nil {
			return r, fmt.Errorf("register source %s: %w", s.Producer, err)
		}
		key := "token-" + s.Producer
		pr, exists := byName[s.Producer]
		var issued contract.IssuedCredential
		switch {
		case exists && pr.Status == "active" && tokens[s.Secret][key] != "":
			r.step("source %s: registered, credential kept", s.Producer)
		case exists && pr.Status == "active":
			if err := admin.Do(ctx, "POST", "/v1/admin/principals/"+pr.PrincipalID+"/rotate", nil, &issued); err != nil {
				return r, fmt.Errorf("rotate %s: %w", s.Producer, err)
			}
			tokens[s.Secret][key] = issued.Token
			r.step("source %s: registered, credential rotated (its token was not in the Secret)", s.Producer)
		default:
			if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: s.Producer, Role: contract.RoleSensor, Target: s.Target, Producer: s.Producer}, &issued); err != nil {
				return r, fmt.Errorf("credential %s: %w", s.Producer, err)
			}
			tokens[s.Secret][key], pr = issued.Token, issued.Principal
			r.step("source %s: registered, credential issued", s.Producer)
		}
		if issued.Principal.PrincipalID != "" {
			pr = issued.Principal
		}
		st.Producers = append(st.Producers, OwnedProducer{Source: s, PrincipalID: pr.PrincipalID})
	}
	// Secrets: tokens, and spool keys created once and never replaced.
	for _, name := range now.Secrets {
		var data map[string]string
		switch name {
		case secretTokens, secretAuditTokens:
			data = tokens[name]
		default:
			if data, err = secretData(ctx, k, p.Namespace, name); err != nil {
				return r, err
			}
			if data["spool.key"] == "" {
				key, err := newSpoolKey()
				if err != nil {
					return r, err
				}
				data = map[string]string{"spool.key": key}
				r.step("secret %s: spool key generated", name)
			}
		}
		if err := applyObj(secretObject(p, name, data)); err != nil {
			return r, err
		}
	}
	for _, o := range now.Objects[1:] {
		if err := applyObj(o); err != nil {
			return r, err
		}
	}
	// Producers the plan no longer has: retire their sources and revoke
	// their credentials (their records stay).
	if prev != nil {
		keep := map[string]bool{}
		for _, s := range now.Sources {
			keep[s.Target+"/"+s.Producer] = true
		}
		for _, op := range prev.Producers {
			if keep[op.Target+"/"+op.Producer] {
				continue
			}
			if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources/retire", contract.SensorSourceRetireRequest{Target: op.Target, Producer: op.Producer, Reason: "drostctl sensor apply: no longer in the plan"}, nil); err != nil {
				return r, fmt.Errorf("retire %s: %w", op.Producer, err)
			}
			if op.PrincipalID != "" {
				if err := admin.Do(ctx, "POST", "/v1/admin/principals/"+op.PrincipalID+"/revoke", contract.RevokeRequest{Reason: "drostctl sensor apply: producer retired"}, nil); err != nil && !conflict(err) {
					return r, fmt.Errorf("revoke %s: %w", op.Producer, err)
				}
			}
			r.step("source %s: retired, credential revoked (records kept)", op.Producer)
		}
	}
	st.AppliedAt = time.Now().UTC()
	st.ChangedAt = st.AppliedAt
	if err := saveState(p, st); err != nil {
		return r, err
	}
	r.OK = true
	return r, nil
}

func conflict(err error) bool {
	var ae *apiclient.Error
	return errors.As(err, &ae) && ae.Status == http.StatusConflict
}

// VerifyResult states each planned source's planes.
type VerifyResult struct {
	OK      bool              `json:"ok"`
	Since   time.Time         `json:"since"`
	Sources []VerifiedSource  `json:"sources"`
	Rollout map[string]string `json:"rollout"`
}

// VerifiedSource is one source's coverage at verification.
type VerifiedSource struct {
	Target   string            `json:"target"`
	Producer string            `json:"producer"`
	Node     string            `json:"node,omitempty"`
	Planes   map[string]string `json:"planes"` // plane -> state: reason
	OK       bool              `json:"ok"`
}

// probed planes are verified end to end by an agent probe; the others can
// only be available.
func probed(p *Profile, plane string) bool {
	switch plane {
	case contract.PlaneProcess, contract.PlaneFlow, contract.PlaneAudit:
		return true
	case contract.PlaneFile:
		return p.Tetragon.FileProbeDir != ""
	case contract.PlaneLog:
		return p.PodLogRoot != ""
	}
	return false
}

// Verify waits up to timeout for every planned source to state each of its
// planes covered (verified where a probe exists, available otherwise):
// healthy pods alone do not pass.
func Verify(ctx context.Context, p *Profile, k *Kube, timeout time.Duration) (*VerifyResult, error) {
	st, err := LoadState(p)
	if err != nil || st == nil {
		return nil, errors.Join(err, errors.New("nothing applied: no state file"))
	}
	_, verify, err := Platform(p)
	if err != nil {
		return nil, err
	}
	since := st.ChangedAt
	if since.IsZero() {
		since = st.AppliedAt
	}
	deadline := time.Now().Add(timeout)
	for {
		res := &VerifyResult{OK: true, Rollout: map[string]string{}, Since: since}
		for _, o := range st.Objects {
			if o.Kind != "DaemonSet" && o.Kind != "Deployment" {
				continue
			}
			done, detail, err := rolledOut(ctx, k, o)
			if err != nil {
				detail = err.Error()
			}
			res.Rollout[o.Name] = detail
			res.OK = res.OK && done
		}
		cov := map[string]contract.SensorCoverage{}
		for _, op := range st.Producers {
			if _, ok := cov[op.Target]; !ok {
				var c contract.SensorCoverage
				if err := verify.Do(ctx, "GET", "/v1/sensor/coverage?target="+op.Target, nil, &c); err != nil {
					return nil, fmt.Errorf("coverage of %s: %w", op.Target, err)
				}
				cov[op.Target] = c
			}
			vs := VerifiedSource{Target: op.Target, Producer: op.Producer, Node: op.NodeName, Planes: map[string]string{}, OK: true}
			found := false
			for _, src := range cov[op.Target].Sources {
				if src.Producer != op.Producer {
					continue
				}
				found = true
				for _, pc := range src.Planes {
					vs.Planes[pc.Plane] = pc.State + ": " + pc.Reason
					good := pc.State == contract.CoverageVerified || (!probed(p, pc.Plane) && pc.State == contract.CoverageAvailable)
					// Only evidence produced after the change counts: the
					// state of the agents before it is no proof of the new
					// ones.
					switch {
					case pc.LastHeartbeatAt == nil || pc.LastHeartbeatAt.Before(since):
						good, vs.Planes[pc.Plane] = false, pc.State+": no heartbeat since the change at "+since.Format(time.RFC3339)
					case probed(p, pc.Plane) && (pc.ProbeVerifiedAt == nil || pc.ProbeVerifiedAt.Before(since)):
						good, vs.Planes[pc.Plane] = false, pc.State+": no probe verified since the change at "+since.Format(time.RFC3339)
					}
					if !good {
						vs.OK = false
					}
				}
			}
			if !found {
				vs.OK, vs.Planes["source"] = false, "not reported by the platform"
			}
			res.OK = res.OK && vs.OK
			res.Sources = append(res.Sources, vs)
		}
		sort.Slice(res.Sources, func(i, j int) bool { return res.Sources[i].Producer < res.Sources[j].Producer })
		if res.OK || time.Now().After(deadline) {
			return res, nil
		}
		select {
		case <-ctx.Done():
			return res, ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

// rolledOut reports whether a DaemonSet or Deployment runs its current
// generation everywhere it should.
func rolledOut(ctx context.Context, k *Kube, o OwnedObject) (bool, string, error) {
	var w struct {
		Metadata struct {
			Generation int64 `json:"generation"`
		} `json:"metadata"`
		Spec struct {
			Replicas *int64 `json:"replicas"`
		} `json:"spec"`
		Status struct {
			ObservedGeneration     int64 `json:"observedGeneration"`
			DesiredNumberScheduled int64 `json:"desiredNumberScheduled"`
			UpdatedNumberScheduled int64 `json:"updatedNumberScheduled"`
			NumberAvailable        int64 `json:"numberAvailable"`
			UpdatedReplicas        int64 `json:"updatedReplicas"`
			AvailableReplicas      int64 `json:"availableReplicas"`
			Replicas               int64 `json:"replicas"`
		} `json:"status"`
	}
	if err := k.Get(ctx, o.Path, &w); err != nil {
		return false, "", err
	}
	st := w.Status
	if o.Kind == "DaemonSet" {
		done := st.ObservedGeneration >= w.Metadata.Generation && st.DesiredNumberScheduled > 0 &&
			st.UpdatedNumberScheduled == st.DesiredNumberScheduled && st.NumberAvailable == st.DesiredNumberScheduled
		return done, fmt.Sprintf("generation %d observed %d: %d desired, %d updated, %d available", w.Metadata.Generation, st.ObservedGeneration,
			st.DesiredNumberScheduled, st.UpdatedNumberScheduled, st.NumberAvailable), nil
	}
	want := int64(1)
	if w.Spec.Replicas != nil {
		want = *w.Spec.Replicas
	}
	done := st.ObservedGeneration >= w.Metadata.Generation && st.UpdatedReplicas == want && st.AvailableReplicas == want && st.Replicas == want
	return done, fmt.Sprintf("generation %d observed %d: %d wanted, %d updated, %d available, %d running", w.Metadata.Generation, st.ObservedGeneration,
		want, st.UpdatedReplicas, st.AvailableReplicas, st.Replicas), nil
}

// Remove deletes the objects this installation recorded (only while their
// UIDs still match), retires its sources and revokes its credentials.
// Evidence on the platform and the agents' node state directories are
// kept; the report names them.
func Remove(ctx context.Context, p *Profile, k *Kube) (*Report, error) {
	r := &Report{}
	st, err := LoadState(p)
	if err != nil || st == nil {
		return r, errors.Join(err, errors.New("nothing applied: no state file"))
	}
	admin, _, err := Platform(p)
	if err != nil {
		return r, err
	}
	for i := len(st.Objects) - 1; i >= 0; i-- {
		o := st.Objects[i]
		if o.Kind == "Namespace" {
			continue // last, below
		}
		switch err := k.Delete(ctx, o.Path, o.UID); {
		case err == nil:
			r.step("deleted %s %s (uid %s)", o.Kind, o.Name, o.UID)
		case IsNotFound(err):
			r.step("%s %s was already gone", o.Kind, o.Name)
		default:
			return r, fmt.Errorf("delete %s %s: %w (a changed UID means it is no longer ours: nothing was deleted)", o.Kind, o.Name, err)
		}
	}
	for _, o := range st.Objects {
		if o.Kind == "Namespace" {
			if err := k.Delete(ctx, o.Path, o.UID); err != nil && !IsNotFound(err) {
				return r, fmt.Errorf("delete namespace %s: %w", o.Name, err)
			}
			r.step("deleted Namespace %s (uid %s)", o.Name, o.UID)
		}
	}
	for _, op := range st.Producers {
		if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources/retire", contract.SensorSourceRetireRequest{Target: op.Target, Producer: op.Producer, Reason: "drostctl sensor remove"}, nil); err != nil {
			return r, fmt.Errorf("retire %s: %w", op.Producer, err)
		}
		if op.PrincipalID != "" {
			if err := admin.Do(ctx, "POST", "/v1/admin/principals/"+op.PrincipalID+"/revoke", contract.RevokeRequest{Reason: "drostctl sensor remove"}, nil); err != nil && !conflict(err) {
				return r, fmt.Errorf("revoke %s: %w", op.Producer, err)
			}
		}
		r.step("source %s: retired, credential revoked (records kept)", op.Producer)
	}
	r.step("kept: all evidence on the platform; the agents' state directories on the nodes (%s, %s-audit)", strings.Replace(nodeHostDir, "%s", p.Installation, 1), strings.Replace(nodeHostDir, "%s", p.Installation, 1))
	if err := os.Rename(p.Path(p.StateFile), p.Path(p.StateFile)+".removed-"+time.Now().UTC().Format("20060102T150405Z")); err != nil {
		return r, err
	}
	r.OK = true
	return r, nil
}

// RotationManager owns only the rollout stamp a rotation writes, so it
// never takes fields of the reviewed plan.
const RotationManager = "drostctl-sensor-rotation"

// Rotate issues new credentials for every recorded producer, replaces the
// tokens in the Secrets and rolls the agents (a pod-template stamp written
// under its own field manager); the previous tokens stop working at once,
// and records sealed meanwhile wait in the agents' spools.
func Rotate(ctx context.Context, p *Profile, k *Kube) (*Report, error) {
	r := &Report{}
	st, err := LoadState(p)
	if err != nil || st == nil {
		return r, errors.Join(err, errors.New("nothing applied: no state file"))
	}
	admin, _, err := Platform(p)
	if err != nil {
		return r, err
	}
	tokens := map[string]map[string]string{}
	for _, op := range st.Producers {
		if tokens[op.Secret] == nil {
			if tokens[op.Secret], err = secretData(ctx, k, p.Namespace, op.Secret); err != nil {
				return r, err
			}
		}
		var issued contract.IssuedCredential
		if err := admin.Do(ctx, "POST", "/v1/admin/principals/"+op.PrincipalID+"/rotate", nil, &issued); err != nil {
			return r, fmt.Errorf("rotate %s: %w", op.Producer, err)
		}
		tokens[op.Secret]["token-"+op.Producer] = issued.Token
		r.step("credential of %s rotated", op.Producer)
	}
	stamp := time.Now().UTC().Format(time.RFC3339)
	for name, data := range tokens {
		o := secretObject(p, name, data)
		if _, err := k.Apply(ctx, o.Path, o.Body); err != nil {
			return r, fmt.Errorf("secret %s: %w", name, err)
		}
		r.step("secret %s updated", name)
	}
	for _, o := range st.Objects {
		if o.Kind != "DaemonSet" && o.Kind != "Deployment" {
			continue
		}
		apiVersion := "apps/v1"
		patch := map[string]any{"apiVersion": apiVersion, "kind": o.Kind, "metadata": map[string]any{"name": o.Name, "namespace": o.Namespace},
			"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"annotations": map[string]any{"drost.ai/credentials-rotated-at": stamp}}}}}
		if _, err := k.applyAs(ctx, o.Path, patch, RotationManager); err != nil {
			return r, fmt.Errorf("roll %s: %w", o.Name, err)
		}
		r.step("%s %s rolled to read the new credentials", o.Kind, o.Name)
	}
	st.ChangedAt = time.Now().UTC()
	if err := saveState(p, st); err != nil {
		return r, err
	}
	r.OK = true
	return r, nil
}
