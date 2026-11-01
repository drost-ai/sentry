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
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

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

// spoolKeySecret reports whether a recorded object is a spool key Secret.
// The agents' spools, kept on the nodes when the agents stop, are sealed
// with these keys: apply and remove keep them recorded (a reinstall adopts
// them), and only PurgeKeys deletes them.
func spoolKeySecret(o OwnedObject) bool {
	return o.Kind == "Secret" && IsSpoolKey(o.Name)
}

// IsSpoolKey reports whether a Secret name is one of the spool keys.
func IsSpoolKey(name string) bool { return name == secretSpoolKey || name == secretAuditKey }

// secretData reads an owned Secret's data (decoded).
func secretData(ctx context.Context, k *Kube, path string) (map[string]string, error) {
	var s struct {
		Data map[string]string `json:"data"`
	}
	if err := k.Get(ctx, path, &s); err != nil {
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

func secretPath(p *Profile, name string) string {
	return "/api/v1/namespaces/" + p.Namespace + "/secrets/" + name
}

func secretObject(p *Profile, name string, data map[string]string) Object {
	enc := map[string]any{}
	for k, v := range data {
		enc[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	return Object{Kind: "Secret", Namespace: p.Namespace, Name: name, Path: secretPath(p, name),
		Body: map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": meta(p, name, p.Namespace, "drost-sentry-sensor"), "data": enc}}
}

// Report is what a lifecycle command did, for the operator (no secrets).
type Report struct {
	Steps []string `json:"steps"`
	OK    bool     `json:"ok"`
}

func (r *Report) step(format string, a ...any) { r.Steps = append(r.Steps, fmt.Sprintf(format, a...)) }

// mutation records each step of a lifecycle operation in the state before
// it happens and its result after, so an interrupted operation leaves a
// record of everything it may have done.
type mutation struct {
	ctx context.Context
	p   *Profile
	k   *Kube
	st  *State
	r   *Report
}

func (m *mutation) begin(what string) error {
	m.st.Operation.Step = what
	return saveState(m.p, m.st)
}

func (m *mutation) done() error {
	m.st.Operation.Step = ""
	return saveState(m.p, m.st)
}

// put creates or updates one object: create-only when the plan found it
// absent, UID-conditioned server-side apply when it is owned. The result,
// or an outcome the API server never confirmed, is recorded before put
// returns.
func (m *mutation) put(o Object, owner Owner) (string, error) {
	if err := m.begin("apply " + o.Kind + " " + o.Name); err != nil {
		return "", err
	}
	var out map[string]any
	var err error
	if owner.State == OwnerOwned {
		out, err = m.k.Apply(m.ctx, o.Path, owner.UID, o.Body)
	} else {
		out, err = m.k.Create(m.ctx, o.Path, o.Body)
	}
	rec := OwnedObject{Kind: o.Kind, Namespace: o.Namespace, Name: o.Name, Path: o.Path}
	if err != nil {
		if OutcomeUnknown(err) {
			rec.UID, rec.OutcomeUnknown = owner.UID, true
			m.st.putObject(rec)
			if serr := m.done(); serr != nil {
				err = errors.Join(err, serr)
			}
		}
		return "", fmt.Errorf("%s %s: %w", o.Kind, o.Name, err)
	}
	md, _ := out["metadata"].(map[string]any)
	rec.UID, _ = md["uid"].(string)
	rec.OutcomeUnknown = rec.UID == ""
	m.st.putObject(rec)
	if err := m.done(); err != nil {
		return "", err
	}
	m.r.step("applied %s %s (uid %s)", o.Kind, o.Name, rec.UID)
	return rec.UID, nil
}

// requestDelete asks for the deletion of a recorded object (UID-checked)
// and marks it deleting. A record of unknown outcome is first resolved by
// the object's labels. It reports false when the record is settled
// without a deletion (already gone, or the object at its path is not
// this installation's).
func (m *mutation) requestDelete(o *OwnedObject) (bool, error) {
	if o.OutcomeUnknown {
		md, err := m.k.GetMeta(m.ctx, o.Path)
		switch {
		case IsNotFound(err):
			m.r.step("%s %s was never created", o.Kind, o.Name)
			return false, nil
		case err != nil:
			return false, err
		case !labelledOurs(m.p, md):
			m.r.step("%s %s exists but is not this installation's: left alone", o.Kind, o.Name)
			return false, nil
		}
		o.UID, o.OutcomeUnknown = md.UID, false
	}
	if o.Deleting {
		return true, nil
	}
	if err := m.begin("delete " + o.Kind + " " + o.Name); err != nil {
		return false, err
	}
	err := m.k.Delete(m.ctx, o.Path, o.UID)
	switch {
	case err == nil:
		o.Deleting = true
		m.r.step("deletion of %s %s (uid %s) accepted", o.Kind, o.Name, o.UID)
	case IsNotFound(err):
		m.r.step("%s %s was already gone", o.Kind, o.Name)
		return false, m.done()
	case IsConflict(err):
		m.r.step("%s %s was replaced by an object this installation did not record: left alone", o.Kind, o.Name)
		return false, m.done()
	case OutcomeUnknown(err):
		o.Deleting = true // confirmed below either way
	default:
		return false, fmt.Errorf("delete %s %s: %w", o.Kind, o.Name, err)
	}
	return true, m.done()
}

// removeGrace bounds how long one lifecycle command waits for accepted
// deletions to complete; deletions still pending are reported and the
// next command confirms them.
var removeGrace = 5 * time.Second

// confirmDeleted waits up to removeGrace for the deleting objects to be
// gone and drops each confirmed one from the state; it returns those still
// present.
func (m *mutation) confirmDeleted(paths []string) ([]OwnedObject, error) {
	deadline := time.Now().Add(removeGrace)
	for {
		var pending []OwnedObject
		for _, path := range paths {
			o := m.st.object(path)
			if o == nil {
				continue
			}
			gone, err := m.k.Gone(m.ctx, o.Path, o.UID)
			if err != nil {
				return nil, err
			}
			if gone {
				m.r.step("%s %s is gone", o.Kind, o.Name)
				m.st.dropObject(o.Path)
				continue
			}
			pending = append(pending, *o)
		}
		if err := saveState(m.p, m.st); err != nil {
			return nil, err
		}
		if len(pending) == 0 || time.Now().After(deadline) {
			return pending, nil
		}
		select {
		case <-m.ctx.Done():
			return pending, m.ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func pendingNames(objs []OwnedObject) string {
	var out []string
	for _, o := range objs {
		out = append(out, o.Kind+" "+o.Name)
	}
	return strings.Join(out, ", ")
}

// principalBinding checks that an existing principal is the sensor
// credential of exactly this source before it is reused or rotated.
func principalBinding(pr contract.Principal, target, producer string) error {
	if pr.Role != contract.RoleSensor || pr.Target != target || pr.Producer != producer {
		return fmt.Errorf("principal %s (%s) is bound to role %s, target %s, producer %s, not to sensor source %s/%s: refusing to reuse or rotate it",
			pr.Name, pr.PrincipalID, pr.Role, pr.Target, pr.Producer, target, producer)
	}
	return nil
}

func activePrincipals(ctx context.Context, admin *apiclient.Client) (map[string]contract.Principal, map[string]contract.Principal, error) {
	var list contract.PrincipalList
	if err := admin.Do(ctx, "GET", "/v1/admin/principals", nil, &list); err != nil {
		return nil, nil, fmt.Errorf("platform principals: %w", err)
	}
	byName, byID := map[string]contract.Principal{}, map[string]contract.Principal{}
	for _, pr := range list.Principals {
		byID[pr.PrincipalID] = pr
		if pr.Status == "active" {
			byName[pr.Name] = pr
		}
	}
	return byName, byID, nil
}

// Apply carries out a reviewed plan. It refuses drift (the cluster, the
// profile, the platform's sources or any planned object's ownership and
// UID changed since the review), takes the installation's lock, records
// its intent before the first side effect and each result after it, and
// creates absent objects create-only and updates owned ones only while
// their UID matches. An interrupted apply is resumed by planning and
// applying again, or undone by remove.
func Apply(ctx context.Context, p *Profile, k *Kube, reviewed *Plan) (*Report, error) {
	r := &Report{}
	unlock, err := lockState(p)
	if err != nil {
		return r, err
	}
	defer unlock()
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
	st := &State{Format: StateFormat, Installation: p.Installation, Cluster: now.Facts.Cluster}
	var prevProducers []OwnedProducer
	if prev != nil {
		st.Objects = append([]OwnedObject(nil), prev.Objects...)
		st.Producers = append([]OwnedProducer(nil), prev.Producers...)
		prevProducers = prev.Producers
		st.Previous, st.Current = prev.Previous, prev.Current
		st.AppliedAt, st.ChangedAt, st.PlanDigest = prev.AppliedAt, prev.ChangedAt, prev.PlanDigest
	}
	if err := begin(p, st, "apply", now.Digest); err != nil {
		return r, err
	}
	m := &mutation{ctx: ctx, p: p, k: k, st: st, r: r}
	if err := applyPlan(m, admin, now, prevProducers); err != nil {
		if ferr := finish(p, st, OpFailed, err); ferr != nil {
			err = errors.Join(err, ferr)
		}
		r.step("apply stopped: %v; the state records every step taken: plan and apply again to resume, or remove", err)
		return r, err
	}
	if st.Current != nil && st.Current.Digest != now.Digest {
		st.Previous = st.Current
	}
	st.Current, st.PlanDigest = now, now.Digest
	st.AppliedAt = time.Now().UTC()
	st.ChangedAt = st.AppliedAt
	if err := finish(p, st, OpComplete, nil); err != nil {
		return r, err
	}
	r.OK = true
	return r, nil
}

func applyPlan(m *mutation, admin *apiclient.Client, pl *Plan, prevProducers []OwnedProducer) error {
	ctx, p, k, st, r := m.ctx, m.p, m.k, m.st, m.r
	// The namespace first (Secrets live in it).
	if _, err := m.put(pl.Objects[0], pl.Facts.Ownership[pl.Objects[0].Path]); err != nil {
		return err
	}
	// The enrollment binding: node agents exchange their pods' projected
	// service-account tokens, verified with the cluster issuer's keys, for
	// their own node's credentials.
	enrolls := false
	for _, s := range pl.Sources {
		enrolls = enrolls || s.Enrollment != ""
	}
	if enrolls {
		if err := m.begin("register enrollment " + p.Installation); err != nil {
			return err
		}
		req := contract.SensorEnrollmentRequest{Cluster: pl.Facts.Cluster, Issuer: pl.Facts.ServiceAccountIssuer, Keys: pl.Facts.ServiceAccountKeys,
			Namespace: p.Namespace, ServiceAccount: nodeServiceAccount}
		if err := admin.Do(ctx, "PUT", "/v1/admin/sensor-enrollments/"+p.Installation, req, nil); err != nil {
			return fmt.Errorf("register enrollment %s: %w", p.Installation, err)
		}
		st.Enrollment = p.Installation
		r.step("enrollment %s registered: node agents of service account %s/%s enroll with issuer %s", p.Installation, p.Namespace, nodeServiceAccount, pl.Facts.ServiceAccountIssuer)
		if err := m.done(); err != nil {
			return err
		}
	}
	// Sources and credentials. A principal of the same name is reused or
	// rotated only when it is this very source's sensor credential.
	byName, _, err := activePrincipals(ctx, admin)
	if err != nil {
		return err
	}
	tokens := map[string]map[string]string{secretAuditTokens: {}}
	if o, ok := pl.Facts.Ownership[secretPath(p, secretAuditTokens)]; ok && o.State == OwnerOwned {
		if tokens[secretAuditTokens], err = secretData(ctx, k, secretPath(p, secretAuditTokens)); err != nil {
			return fmt.Errorf("secret %s: %w", secretAuditTokens, err)
		}
	}
	keep := map[string]map[string]string{secretAuditTokens: {}}
	for _, s := range pl.Sources {
		// The source is recorded before it is registered, so an
		// interruption never leaves a registration the state does not name.
		if st.producer(s.Target, s.Producer) == nil {
			st.putProducer(OwnedProducer{Source: s})
		}
		if err := m.begin("register source " + s.Target + "/" + s.Producer); err != nil {
			return err
		}
		req := contract.SensorSourceRequest{Target: s.Target, Producer: s.Producer, Cluster: pl.Facts.Cluster, NodeUID: s.NodeUID, NodeName: s.NodeName, Kinds: s.Kinds, Enrollment: s.Enrollment}
		if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", req, nil); err != nil {
			return fmt.Errorf("register source %s: %w", s.Producer, err)
		}
		key := "token-" + s.Producer
		pr, exists := byName[s.Producer]
		if exists {
			if err := principalBinding(pr, s.Target, s.Producer); err != nil {
				return err
			}
		}
		var issued contract.IssuedCredential
		switch {
		case s.Enrollment != "" && exists:
			r.step("source %s: registered for enrollment, credential kept", s.Producer)
		case s.Enrollment != "":
			// Created here, handed out only by enrollment to a pod on the
			// source's node: drostctl never keeps the token.
			if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: s.Producer, Role: contract.RoleSensor, Target: s.Target, Producer: s.Producer}, &issued); err != nil {
				return fmt.Errorf("credential %s: %w", s.Producer, err)
			}
			pr, issued.Token = issued.Principal, ""
			r.step("source %s: registered for enrollment, credential created (issued to its node's agent when it enrolls)", s.Producer)
		case exists && tokens[s.Secret][key] != "":
			r.step("source %s: registered, credential kept", s.Producer)
		case exists:
			if err := admin.Do(ctx, "POST", "/v1/admin/principals/"+pr.PrincipalID+"/rotate", nil, &issued); err != nil {
				return fmt.Errorf("rotate %s: %w", s.Producer, err)
			}
			r.step("source %s: registered, credential rotated (its token was not in the Secret)", s.Producer)
		default:
			if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: s.Producer, Role: contract.RoleSensor, Target: s.Target, Producer: s.Producer}, &issued); err != nil {
				return fmt.Errorf("credential %s: %w", s.Producer, err)
			}
			r.step("source %s: registered, credential issued", s.Producer)
		}
		if s.Secret != "" {
			if issued.Principal.PrincipalID != "" {
				pr, tokens[s.Secret][key] = issued.Principal, issued.Token
			}
			keep[s.Secret][key] = tokens[s.Secret][key]
		}
		st.putProducer(OwnedProducer{Source: s, PrincipalID: pr.PrincipalID})
		if err := m.done(); err != nil {
			return err
		}
	}
	// Secrets: the tokens of the planned sources only, and spool keys
	// created once and never replaced.
	for _, name := range pl.Secrets {
		owner := pl.Facts.Ownership[secretPath(p, name)]
		var data map[string]string
		switch name {
		case secretAuditTokens:
			data = keep[name]
		default:
			data = map[string]string{}
			if owner.State == OwnerOwned {
				if data, err = secretData(ctx, k, secretPath(p, name)); err != nil {
					return fmt.Errorf("secret %s: %w", name, err)
				}
			}
			if data["spool.key"] == "" {
				key, err := newSpoolKey()
				if err != nil {
					return err
				}
				data = map[string]string{"spool.key": key}
				r.step("secret %s: spool key generated", name)
			} else {
				r.step("secret %s: existing spool key kept", name)
			}
		}
		if _, err := m.put(secretObject(p, name, data), owner); err != nil {
			return err
		}
	}
	for _, o := range pl.Objects[1:] {
		if _, err := m.put(o, pl.Facts.Ownership[o.Path]); err != nil {
			return err
		}
	}
	// Recorded objects the profile no longer generates.
	var deleting []string
	for _, d := range pl.Deletes {
		o := st.object(d.Path)
		if o == nil {
			continue
		}
		requested, err := m.requestDelete(o)
		if err != nil {
			return err
		}
		if requested {
			deleting = append(deleting, o.Path)
		} else {
			st.dropObject(o.Path)
		}
	}
	if pending, err := m.confirmDeleted(deleting); err != nil {
		return err
	} else if len(pending) > 0 {
		r.step("still being deleted (finalizers or background deletion): %s; the next apply or remove confirms them", pendingNames(pending))
	}
	// Producers the plan no longer has: retire their sources and revoke
	// their credentials (their records stay).
	planned := map[string]bool{}
	for _, s := range pl.Sources {
		planned[s.Target+"/"+s.Producer] = true
	}
	for _, op := range prevProducers {
		if planned[op.Target+"/"+op.Producer] {
			continue
		}
		if err := retireProducer(m, admin, op, "drostctl sensor apply: no longer in the plan"); err != nil {
			return err
		}
	}
	return nil
}

// retireProducer retires a source and revokes its credential (records
// stay), then drops it from the state.
func retireProducer(m *mutation, admin *apiclient.Client, op OwnedProducer, reason string) error {
	if err := m.begin("retire source " + op.Target + "/" + op.Producer); err != nil {
		return err
	}
	if err := admin.Do(m.ctx, "POST", "/v1/admin/sensor-sources/retire", contract.SensorSourceRetireRequest{Target: op.Target, Producer: op.Producer, Reason: reason}, nil); err != nil && !conflict(err) {
		return fmt.Errorf("retire %s: %w", op.Producer, err)
	}
	if op.PrincipalID == "" {
		// Recorded before its credential was issued: find it by name.
		byName, _, err := activePrincipals(m.ctx, admin)
		if err != nil {
			return err
		}
		if pr, ok := byName[op.Producer]; ok {
			if err := principalBinding(pr, op.Target, op.Producer); err != nil {
				return err
			}
			op.PrincipalID = pr.PrincipalID
		}
	}
	if op.PrincipalID != "" {
		if err := admin.Do(m.ctx, "POST", "/v1/admin/principals/"+op.PrincipalID+"/revoke", contract.RevokeRequest{Reason: reason}, nil); err != nil && !conflict(err) {
			return fmt.Errorf("revoke %s: %w", op.Producer, err)
		}
	}
	m.st.dropProducer(op.Target, op.Producer)
	m.r.step("source %s: retired, credential revoked (records kept)", op.Producer)
	return m.done()
}

func conflict(err error) bool {
	var ae *apiclient.Error
	return errors.As(err, &ae) && ae.Status == http.StatusConflict
}

// Verification windows (KS-19 second review): every planned plane must
// stay covered, with no loss, degradation, rollout or agent restart, for a
// window longer than one 30 s loss and staleness interval, and state
// evidence produced inside it. An audit plane read from the provider
// (CloudWatch) is held to the provider's budget instead.
var (
	verifyWindow   = 60 * time.Second
	providerWindow = 5 * time.Minute
	verifyPoll     = 3 * time.Second
)

// Verification statuses.
const (
	// VerifyHealthy: every planned plane held its window.
	VerifyHealthy = "healthy"
	// VerifyPartial: every plane reports, with evidence since the change
	// and since verify started, but some are degraded or kept restarting
	// their windows (loss, degradation, restarts): a noisy fixture stays
	// partial; it is not called healthy after a short quiet gap.
	VerifyPartial = "partial"
	// VerifyUnverified: a plane is not covered, the rollout is not
	// complete, or evidence after the change or after verify started is
	// missing.
	VerifyUnverified = "unverified"
	// VerifySnapshot: one reading (status), no window observed.
	VerifySnapshot = "snapshot"
)

// VerifyResult states each planned source's planes.
type VerifyResult struct {
	OK      bool              `json:"ok"`
	Status  string            `json:"status"`
	Since   time.Time         `json:"since"`
	Started time.Time         `json:"started"`
	Sources []VerifiedSource  `json:"sources"`
	Rollout map[string]string `json:"rollout"`
}

// VerifiedSource is one source's coverage at verification.
type VerifiedSource struct {
	Target   string            `json:"target"`
	Producer string            `json:"producer"`
	Node     string            `json:"node,omitempty"`
	Planes   map[string]string `json:"planes"` // plane -> state: reason, and its window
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

// loadApplied reads the state of an applied (not removed) installation and
// checks that the context still reaches its cluster.
func loadApplied(ctx context.Context, p *Profile, k *Kube) (*State, error) {
	st, err := LoadState(p)
	if err != nil {
		return nil, err
	}
	if st == nil || st.Removed {
		return nil, errors.New("nothing applied: no state file")
	}
	cluster, err := k.ClusterIncarnation(ctx)
	if err != nil {
		return nil, err
	}
	return st, checkCluster(st, cluster)
}

// Verify waits up to timeout for every planned source to state each of its
// planes covered (verified where a probe exists, available otherwise) with
// evidence produced after the last change, and then to hold that for its
// window: the window restarts on any loss, degradation, rollout or agent
// restart, and passes only with a heartbeat (and a probe, where one
// exists) produced inside it. Healthy pods alone do not pass, nor do
// workloads replaced since they were recorded. Each source's times are
// compared only with its own earlier times and with the platform's view;
// the window is measured on this host's monotonic clock. A timeout of
// zero is one reading (a snapshot, never OK).
func Verify(ctx context.Context, p *Profile, k *Kube, timeout time.Duration) (*VerifyResult, error) {
	st, err := loadApplied(ctx, p, k)
	if err != nil {
		return nil, err
	}
	_, verify, err := Platform(p)
	if err != nil {
		return nil, err
	}
	since := st.ChangedAt
	if since.IsZero() {
		since = st.AppliedAt
	}
	started := time.Now()
	deadline := started.Add(timeout)
	watches := map[string]*planeWatch{}
	agents := ""
	for {
		now := time.Now()
		res := &VerifyResult{OK: true, Status: VerifyHealthy, Rollout: map[string]string{}, Since: since, Started: started.UTC()}
		rolled := true
		for _, o := range st.Objects {
			if o.Kind != "DaemonSet" && o.Kind != "Deployment" {
				continue
			}
			done, detail, err := rolledOut(ctx, k, o)
			if err != nil {
				detail = err.Error()
			}
			res.Rollout[o.Name] = detail
			rolled = rolled && done
		}
		pods, err := agentPods(ctx, k, p)
		if err != nil {
			return nil, err
		}
		// A rollout step or an agent restart (another pod, or a container
		// restarted) starts every window over.
		sig := fmt.Sprint(res.Rollout) + "|" + pods
		restarted := agents != "" && sig != agents
		agents = sig
		cov := map[string]contract.SensorCoverage{}
		allHealthy, allFresh, reset := rolled, true, false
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
					why, degraded := covered(p, pc, since)
					if !rolled && why == "" {
						why = pc.State + ": rollout not complete"
					}
					w := watches[op.Producer+"/"+pc.Plane]
					if w == nil {
						w = &planeWatch{first: pc}
						watches[op.Producer+"/"+pc.Plane] = w
					}
					w.observe(now, pc, why, restarted)
					window := verifyWindow
					if op.NodeName == "" && pc.Plane == contract.PlaneAudit && p.Audit != nil && p.Audit.CloudWatch != nil && providerWindow > window {
						window = providerWindow
					}
					held, msg := w.state(p, pc, now, window, timeout == 0)
					vs.Planes[pc.Plane] = msg
					vs.OK = vs.OK && held
					reset = reset || degraded || (!held && w.resets > 0)
					allHealthy = allHealthy && (why == "" || degraded)
					allFresh = allFresh && fresh(p, pc, w.first)
				}
			}
			if !found {
				vs.OK, vs.Planes["source"] = false, "not reported by the platform"
				allHealthy = false
			}
			res.OK = res.OK && vs.OK
			res.Sources = append(res.Sources, vs)
		}
		res.OK = res.OK && rolled
		switch {
		case timeout == 0:
			res.OK, res.Status = false, VerifySnapshot
		case res.OK:
		case allHealthy && allFresh && reset:
			res.Status = VerifyPartial
		default:
			res.Status = VerifyUnverified
		}
		sort.Slice(res.Sources, func(i, j int) bool { return res.Sources[i].Producer < res.Sources[j].Producer })
		if res.OK || timeout == 0 || time.Now().After(deadline) {
			return res, nil
		}
		select {
		case <-ctx.Done():
			return res, ctx.Err()
		case <-time.After(verifyPoll):
		}
	}
}

// covered says why a plane is not covered with evidence produced since
// the change ("" when it is), and whether it is only degraded: reporting,
// with that evidence, but stating loss or a degradation.
func covered(p *Profile, pc contract.PlaneCoverage, since time.Time) (string, bool) {
	switch {
	case pc.LastHeartbeatAt == nil || pc.LastHeartbeatAt.Before(since):
		// Only evidence produced after the change counts: the state of
		// the agents before it is no proof of the new ones.
		return pc.State + ": no heartbeat since the change at " + since.Format(time.RFC3339), false
	case probed(p, pc.Plane) && (pc.ProbeVerifiedAt == nil || pc.ProbeVerifiedAt.Before(since)):
		return pc.State + ": no probe verified since the change at " + since.Format(time.RFC3339), false
	case pc.State == contract.CoverageVerified || (!probed(p, pc.Plane) && pc.State == contract.CoverageAvailable):
		return "", false
	}
	return pc.State + ": " + pc.Reason, pc.State == contract.CoverageDegraded
}

// fresh reports whether a plane stated a heartbeat (and a probe, where one
// exists) after the reading before: the source's own times, compared only
// with each other.
func fresh(p *Profile, pc, before contract.PlaneCoverage) bool {
	later := func(t, than *time.Time) bool { return t != nil && (than == nil || t.After(*than)) }
	return later(pc.LastHeartbeatAt, before.LastHeartbeatAt) && (!probed(p, pc.Plane) || later(pc.ProbeVerifiedAt, before.ProbeVerifiedAt))
}

// planeWatch follows one plane through verification.
type planeWatch struct {
	first   contract.PlaneCoverage // the reading when verify started
	running bool                   // a window is running
	start   time.Time
	base    contract.PlaneCoverage // the reading when the window started
	resets  int
	cause   string // what last ended a window, or keeps it from starting
}

// observe starts, keeps or restarts the plane's window on one reading.
func (w *planeWatch) observe(now time.Time, pc contract.PlaneCoverage, why string, restarted bool) {
	cause := why
	if cause == "" && w.running {
		if restarted {
			cause = "a rollout step or an agent restart"
		} else {
			cause = lossSince(w.base, pc)
		}
	}
	switch {
	case why != "":
		if w.running {
			w.resets++
		}
		w.running, w.cause = false, cause
	case !w.running || cause != "":
		if cause != "" {
			w.resets++
			w.cause = cause
		}
		w.running, w.start, w.base = true, now, pc
	}
}

// state reports whether the plane held its window and says so.
func (w *planeWatch) state(p *Profile, pc contract.PlaneCoverage, now time.Time, window time.Duration, snapshot bool) (bool, string) {
	if !w.running {
		return false, w.cause
	}
	msg := pc.State
	if pc.Reason != "" {
		msg += ": " + pc.Reason
	}
	if snapshot {
		return false, msg + "; snapshot: no window observed"
	}
	held := now.Sub(w.start).Round(time.Second)
	if held >= window && fresh(p, pc, w.base) {
		return true, fmt.Sprintf("%s; stable %s", msg, held)
	}
	msg += fmt.Sprintf("; stable %s of %s", held, window)
	if held >= window {
		msg += ", waiting for a heartbeat or probe stated inside the window"
	}
	if w.resets > 0 {
		msg += fmt.Sprintf("; window restarted %d times, last by %s", w.resets, w.cause)
	}
	return false, msg
}

// lossSince says what loss or degradation a plane stated since an earlier
// reading ("" for none).
func lossSince(base, pc contract.PlaneCoverage) string {
	switch {
	case pc.Gaps > base.Gaps:
		return fmt.Sprintf("loss (%d gap records)", pc.Gaps-base.Gaps)
	case pc.LostKnown > base.LostKnown:
		return fmt.Sprintf("loss (%d events)", pc.LostKnown-base.LostKnown)
	case pc.LossUncertain && !base.LossUncertain:
		return "loss of unknown extent"
	}
	var after time.Time
	if n := len(base.History); n > 0 {
		after = base.History[n-1].From
	}
	for _, iv := range pc.History {
		if iv.From.After(after) && iv.State != contract.CoverageVerified && iv.State != contract.CoverageAvailable {
			return "degradation (" + iv.State + ": " + iv.Reason + ")"
		}
	}
	return ""
}

// agentPods lists the installation's agent pods by UID with their
// containers' restart counts.
func agentPods(ctx context.Context, k *Kube, p *Profile) (string, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				UID string `json:"uid"`
			} `json:"metadata"`
			Status struct {
				ContainerStatuses []struct {
					RestartCount int `json:"restartCount"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	q := url.Values{"labelSelector": {"app.kubernetes.io/managed-by=drostctl,drost.ai/installation=" + p.Installation}}
	if err := k.Get(ctx, "/api/v1/namespaces/"+p.Namespace+"/pods?"+q.Encode(), &list); err != nil {
		return "", fmt.Errorf("agent pods: %w", err)
	}
	var out []string
	for _, it := range list.Items {
		n := 0
		for _, c := range it.Status.ContainerStatuses {
			n += c.RestartCount
		}
		out = append(out, fmt.Sprintf("%s:%d", it.Metadata.UID, n))
	}
	sort.Strings(out)
	return strings.Join(out, ","), nil
}

// rolledOut reports whether a recorded DaemonSet or Deployment (the very
// object recorded: same UID) runs its current generation everywhere it
// should.
func rolledOut(ctx context.Context, k *Kube, o OwnedObject) (bool, string, error) {
	var w struct {
		Metadata struct {
			UID        string `json:"uid"`
			Generation int64  `json:"generation"`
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
	if w.Metadata.UID != o.UID {
		return false, fmt.Sprintf("replaced: uid %s, recorded %s", w.Metadata.UID, o.UID), nil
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

// Remove deletes the objects this installation recorded (each only while
// its UID still matches) and confirms they are gone, then retires its
// sources and revokes their credentials. It keeps all evidence on the
// platform, the agents' state directories on the nodes, the spool key
// Secrets their spools are sealed with (PurgeKeys deletes those) and the
// namespace, which may hold objects this installation does not own; the
// report names them. Deletions still in progress (finalizers, background
// deletion) leave the state in place and fail the command: running remove
// again resumes it.
func Remove(ctx context.Context, p *Profile, k *Kube) (*Report, error) {
	r := &Report{}
	unlock, err := lockState(p)
	if err != nil {
		return r, err
	}
	defer unlock()
	st, err := loadApplied(ctx, p, k)
	if err != nil {
		return r, err
	}
	admin, _, err := Platform(p)
	if err != nil {
		return r, err
	}
	archive, err := json.MarshalIndent(st, "", " ")
	if err != nil {
		return r, err
	}
	if err := begin(p, st, "remove", ""); err != nil {
		return r, err
	}
	m := &mutation{ctx: ctx, p: p, k: k, st: st, r: r}
	err = removeInstallation(m, admin, archive)
	switch {
	case errors.Is(err, ErrPendingDeletion):
		if ferr := finish(p, st, OpPendingDeletion, err); ferr != nil {
			err = errors.Join(err, ferr)
		}
		return r, err
	case err != nil:
		if ferr := finish(p, st, OpFailed, err); ferr != nil {
			err = errors.Join(err, ferr)
		}
		r.step("remove stopped: %v; the state records every step taken: run remove again to resume", err)
		return r, err
	}
	r.OK = true
	return r, nil
}

// ErrPendingDeletion means accepted deletions have not completed yet:
// running remove again confirms them and continues.
var ErrPendingDeletion = errors.New("objects are still being deleted")

func removeInstallation(m *mutation, admin *apiclient.Client, archive []byte) error {
	p, st, r := m.p, m.st, m.r
	var deleting []string
	for i := len(st.Objects) - 1; i >= 0; i-- {
		o := &st.Objects[i]
		if o.Kind == "Namespace" || spoolKeySecret(*o) {
			continue
		}
		requested, err := m.requestDelete(o)
		if err != nil {
			return err
		}
		if requested {
			deleting = append(deleting, o.Path)
		}
	}
	// Records settled without a deletion leave the state.
	kept := st.Objects[:0]
	for _, o := range st.Objects {
		if o.Kind == "Namespace" || o.Deleting || spoolKeySecret(o) {
			kept = append(kept, o)
		}
	}
	st.Objects = kept
	pending, err := m.confirmDeleted(deleting)
	if err != nil {
		return err
	}
	if len(pending) > 0 {
		r.step("still being deleted: %s (finalizers or background deletion); sources and credentials are untouched until they are gone", pendingNames(pending))
		return fmt.Errorf("%w: %s: run remove again to confirm", ErrPendingDeletion, pendingNames(pending))
	}
	for _, op := range append([]OwnedProducer(nil), st.Producers...) {
		if err := retireProducer(m, admin, op, "drostctl sensor remove"); err != nil {
			return err
		}
	}
	if st.Enrollment != "" {
		if err := m.begin("remove enrollment " + st.Enrollment); err != nil {
			return err
		}
		var ae *apiclient.Error
		if err := admin.Do(m.ctx, "DELETE", "/v1/admin/sensor-enrollments/"+st.Enrollment, nil, nil); err != nil && !(errors.As(err, &ae) && ae.Status == http.StatusNotFound) {
			return fmt.Errorf("remove enrollment %s: %w", st.Enrollment, err)
		}
		r.step("enrollment %s removed: no node agent can enroll through it", st.Enrollment)
		st.Enrollment = ""
		if err := m.done(); err != nil {
			return err
		}
	}
	r.step("kept: all evidence on the platform; the agents' state directories on the nodes (%s, %s-audit): records still in their spools were not delivered (their credentials are revoked), and a reinstall's agents quarantine them and state their loss",
		strings.Replace(nodeHostDir, "%s", p.Installation, 1), strings.Replace(nodeHostDir, "%s", p.Installation, 1))
	for _, o := range st.Objects {
		switch {
		case o.Kind == "Namespace":
			r.step("kept: namespace %s (uid %s): it may hold objects this installation does not own; delete it yourself once it holds nothing you need", o.Name, o.UID)
		case spoolKeySecret(o):
			r.step("kept: Secret %s (uid %s), the key the agents' spools kept on the nodes are sealed with: a reinstall adopts it; purge-keys deletes it once those spools are not needed", o.Name, o.UID)
		}
	}
	stamp := time.Now().UTC()
	if err := writeDurable(p.Path(p.StateFile)+".removed-"+stamp.Format("20060102T150405Z"), archive); err != nil {
		return err
	}
	st.Removed, st.RemovedAt, st.PlanDigest = true, &stamp, ""
	return finish(p, st, OpComplete, nil)
}

// PurgeKeys deletes the spool key Secrets a removed installation kept
// (each only while its UID still matches) and confirms they are gone.
// Records still in the agents' spools on the nodes can then no longer be
// opened: the agents of a later reinstall quarantine them unread and
// state their loss. An applied installation's keys are in use: remove it
// first.
func PurgeKeys(ctx context.Context, p *Profile, k *Kube) (*Report, error) {
	r := &Report{}
	unlock, err := lockState(p)
	if err != nil {
		return r, err
	}
	defer unlock()
	st, err := LoadState(p)
	if err != nil {
		return r, err
	}
	if st == nil || !st.Removed {
		return r, errors.New("purge-keys deletes a removed installation's spool keys; this one is not removed (its agents use them): remove it first")
	}
	cluster, err := k.ClusterIncarnation(ctx)
	if err != nil {
		return r, err
	}
	if err := checkCluster(st, cluster); err != nil {
		return r, err
	}
	if err := begin(p, st, "purge-keys", ""); err != nil {
		return r, err
	}
	m := &mutation{ctx: ctx, p: p, k: k, st: st, r: r}
	err = purgeKeys(m)
	status := OpComplete
	switch {
	case errors.Is(err, ErrPendingDeletion):
		status = OpPendingDeletion
	case err != nil:
		status = OpFailed
	}
	if ferr := finish(p, st, status, err); ferr != nil {
		err = errors.Join(err, ferr)
	}
	r.OK = err == nil
	return r, err
}

func purgeKeys(m *mutation) error {
	var keys, deleting []string
	for _, o := range m.st.Objects {
		if spoolKeySecret(o) {
			keys = append(keys, o.Path)
		}
	}
	for _, path := range keys {
		o := m.st.object(path)
		requested, err := m.requestDelete(o)
		if err != nil {
			return err
		}
		if requested {
			deleting = append(deleting, path)
		} else {
			m.st.dropObject(path)
		}
	}
	pending, err := m.confirmDeleted(deleting)
	if err != nil {
		return err
	}
	if len(pending) > 0 {
		return fmt.Errorf("%w: %s: run purge-keys again to confirm", ErrPendingDeletion, pendingNames(pending))
	}
	if len(keys) == 0 {
		m.r.step("no spool keys kept")
	} else {
		m.r.step("spool keys deleted: records still in the agents' spools on the nodes (%s, %s-audit) can no longer be opened; a reinstall's agents quarantine them and state their loss",
			strings.Replace(nodeHostDir, "%s", m.p.Installation, 1), strings.Replace(nodeHostDir, "%s", m.p.Installation, 1))
	}
	return nil
}

// RotationManager owns only the rollout stamp a rotation writes, so it
// never takes fields of the reviewed plan.
const RotationManager = "drostctl-sensor-rotation"

// Rotate issues new credentials for every recorded producer (each checked
// to be that source's sensor credential), replaces the tokens in the
// recorded Secrets and rolls the recorded agents (a pod-template stamp
// written under its own field manager), every write conditioned on the
// recorded UID. The previous tokens stop working at once; records sealed
// meanwhile wait in the agents' spools.
func Rotate(ctx context.Context, p *Profile, k *Kube) (*Report, error) {
	r := &Report{}
	unlock, err := lockState(p)
	if err != nil {
		return r, err
	}
	defer unlock()
	st, err := loadApplied(ctx, p, k)
	if err != nil {
		return r, err
	}
	admin, _, err := Platform(p)
	if err != nil {
		return r, err
	}
	if err := begin(p, st, "rotate", ""); err != nil {
		return r, err
	}
	m := &mutation{ctx: ctx, p: p, k: k, st: st, r: r}
	if err := rotate(m, admin); err != nil {
		if ferr := finish(p, st, OpFailed, err); ferr != nil {
			err = errors.Join(err, ferr)
		}
		return r, err
	}
	st.ChangedAt = time.Now().UTC()
	if err := finish(p, st, OpComplete, nil); err != nil {
		return r, err
	}
	r.OK = true
	return r, nil
}

func rotate(m *mutation, admin *apiclient.Client) error {
	ctx, p, k, st, r := m.ctx, m.p, m.k, m.st, m.r
	_, byID, err := activePrincipals(ctx, admin)
	if err != nil {
		return err
	}
	secrets := map[string]*OwnedObject{}
	for _, op := range st.Producers {
		if op.Secret == "" || secrets[op.Secret] != nil {
			continue
		}
		rec := st.object(secretPath(p, op.Secret))
		if rec == nil || rec.UID == "" || rec.OutcomeUnknown {
			return fmt.Errorf("secret %s is not recorded with its UID: apply again before rotating", op.Secret)
		}
		secrets[op.Secret] = rec
	}
	for _, op := range st.Producers {
		pr, ok := byID[op.PrincipalID]
		if !ok || pr.Status != "active" {
			return fmt.Errorf("the credential of %s (%s) is not an active principal: apply again before rotating", op.Producer, op.PrincipalID)
		}
		if err := principalBinding(pr, op.Target, op.Producer); err != nil {
			return err
		}
	}
	// Every object the rotation writes must still be the recorded one
	// before any credential changes (the writes are UID-conditioned too):
	// a refused Secret write after the rotation would leave the agents
	// with revoked tokens.
	check := func(o OwnedObject) error {
		md, err := k.GetMeta(ctx, o.Path)
		if err != nil {
			return fmt.Errorf("%s %s: %w", o.Kind, o.Name, err)
		}
		if !labelledOurs(p, md) || md.UID != o.UID {
			return fmt.Errorf("%s %s is not the recorded object (uid %s, recorded %s): refusing to rotate", o.Kind, o.Name, md.UID, o.UID)
		}
		return nil
	}
	for _, rec := range secrets {
		if err := check(*rec); err != nil {
			return err
		}
	}
	for _, o := range st.Objects {
		if o.Kind == "DaemonSet" || o.Kind == "Deployment" {
			if err := check(o); err != nil {
				return err
			}
		}
	}
	tokens := map[string]map[string]string{}
	for name := range secrets {
		tokens[name] = map[string]string{}
	}
	for _, op := range st.Producers {
		if op.Secret == "" {
			continue // enrolled: rotated when the rolled agent enrolls again
		}
		if err := m.begin("rotate credential " + op.Producer); err != nil {
			return err
		}
		var issued contract.IssuedCredential
		if err := admin.Do(ctx, "POST", "/v1/admin/principals/"+op.PrincipalID+"/rotate", nil, &issued); err != nil {
			return fmt.Errorf("rotate %s: %w", op.Producer, err)
		}
		tokens[op.Secret]["token-"+op.Producer] = issued.Token
		r.step("credential of %s rotated", op.Producer)
	}
	names := make([]string, 0, len(secrets))
	for name := range secrets {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		rec := secrets[name]
		if _, err := m.put(secretObject(p, name, tokens[name]), Owner{State: OwnerOwned, UID: rec.UID}); err != nil {
			return err
		}
	}
	stamp := time.Now().UTC().Format(time.RFC3339)
	for _, o := range st.Objects {
		if o.Kind != "DaemonSet" && o.Kind != "Deployment" {
			continue
		}
		if err := m.begin("roll " + o.Kind + " " + o.Name); err != nil {
			return err
		}
		patch := map[string]any{"apiVersion": "apps/v1", "kind": o.Kind, "metadata": map[string]any{"name": o.Name, "namespace": o.Namespace},
			"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"annotations": map[string]any{"drost.ai/credentials-rotated-at": stamp}}}}}
		if _, err := k.applyAs(ctx, o.Path, o.UID, patch, RotationManager); err != nil {
			return fmt.Errorf("roll %s: %w", o.Name, err)
		}
		if o.Kind == "DaemonSet" {
			r.step("%s %s rolled: each node's new agent enrolls again, which rotates its node's credentials", o.Kind, o.Name)
		} else {
			r.step("%s %s rolled to read the new credentials", o.Kind, o.Name)
		}
		if err := m.done(); err != nil {
			return err
		}
	}
	return nil
}
