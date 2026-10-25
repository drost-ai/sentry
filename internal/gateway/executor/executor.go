// Package executor is the gateway side of the action boundary. It holds the
// executor credential (never a defender or admin credential), long-polls the
// platform for the target's desired policy set, validates and installs it
// atomically in a local table that the capture middleware consults for every
// request, and acknowledges what it installed.
//
// Enforcement is local: policies are evaluated in the request path without
// contacting the platform, and each policy stops applying at its lease end on
// the gateway's own clock even if the platform or the issuing agent is
// unreachable. The local deadline is the earlier of the absolute expiry and
// the remaining lease measured from the platform's clock at fetch time, so
// clock skew can shorten but never extend a control. The installed set is
// cached (with an integrity MAC) so enforcement survives a gateway restart
// while the platform is down; a cache that fails its MAC is discarded and
// reported, never trusted.
package executor

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/capture"
	"github.com/drost-ai/sentry/internal/policy"
	"github.com/drost-ai/sentry/internal/seal"
)

const cacheFormat = "drost.sentry.policy-cache.v1"

type activePolicy struct {
	pol         contract.GatewayPolicy
	notBefore   time.Time
	localExpiry time.Time
}

type table struct {
	revision  uint64
	protected policy.Protected
	denies    []activePolicy
	exempts   []activePolicy
}

// Stats are executor counters.
type Stats struct {
	SetsApplied    atomic.Int64
	Rejected       atomic.Int64
	Connected      atomic.Bool
	LastAppliedRev atomic.Uint64
	LastAckNanos   atomic.Int64
	CacheLoaded    atomic.Bool
	CacheRejected  atomic.Bool
	SkewMillis     atomic.Int64
}

// Executor syncs and enforces policies for one target.
type Executor struct {
	target     string
	client     *apiclient.Client
	cachePath  string
	macKey     []byte
	log        *slog.Logger
	now        func() time.Time
	current    atomic.Pointer[table]
	pendingAck atomic.Bool
	lastSet    atomic.Pointer[contract.PolicySet]
	Stats      Stats
}

// New creates an executor. key is the gateway spool key (used only for the
// cache MAC subkey).
func New(target string, client *apiclient.Client, stateDir string, key *seal.Key, log *slog.Logger) *Executor {
	e := &Executor{target: target, client: client, cachePath: filepath.Join(stateDir, "policy-cache.json"), macKey: key.Subkey(seal.PurposeMAC), log: log, now: time.Now}
	e.current.Store(&table{})
	return e
}

type cacheFile struct {
	Format    string                  `json:"format"`
	Target    string                  `json:"target"`
	Set       contract.PolicySet      `json:"set"`
	Deadlines map[string][2]time.Time `json:"deadlines"`
	MAC       string                  `json:"mac"`
}

func (e *Executor) cacheMAC(c cacheFile) string {
	c.MAC = ""
	data, _ := json.Marshal(c)
	m := hmac.New(sha256.New, e.macKey)
	m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}

// LoadCache installs the cached set from a previous run, minus anything
// already expired, so enforcement continues while the platform is
// unreachable. The cached set is acknowledged on the next connection.
func (e *Executor) LoadCache() error {
	data, err := os.ReadFile(e.cachePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var c cacheFile
	if err := json.Unmarshal(data, &c); err != nil || c.Format != cacheFormat || c.Target != e.target || !hmac.Equal([]byte(c.MAC), []byte(e.cacheMAC(c))) {
		e.Stats.CacheRejected.Store(true)
		e.log.Error("policy cache failed integrity check; discarded until the platform is reachable")
		return nil
	}
	t, _ := e.build(c.Set, c.Deadlines)
	e.current.Store(t)
	e.lastSet.Store(&c.Set)
	e.Stats.CacheLoaded.Store(true)
	e.Stats.LastAppliedRev.Store(c.Set.SetRevision)
	e.pendingAck.Store(true)
	e.log.Info("policy cache loaded", "set_revision", c.Set.SetRevision, "policies", len(t.denies)+len(t.exempts))
	return nil
}

// build validates a set and produces the evaluation table plus per-policy
// results. deadlines, when given (from the cache), pin previously computed
// local windows so a restart cannot extend them.
func (e *Executor) build(set contract.PolicySet, deadlines map[string][2]time.Time) (*table, []contract.PolicyApplyResult) {
	now := e.now()
	t := &table{revision: set.SetRevision, protected: policy.Protected{Routes: set.Protected.Routes, Methods: set.Protected.Methods}}
	var results []contract.PolicyApplyResult
	for _, p := range set.Policies {
		res := contract.PolicyApplyResult{PolicyID: p.PolicyID, Revision: p.Revision, ActionID: p.ActionID, Result: "applied"}
		err := p.Validate()
		if err == nil && (p.Format != contract.FormatGatewayPolicy || p.Target != e.target) {
			err = errors.New("policy is for another target or format")
		}
		if err != nil {
			res.Result, res.Error = "rejected", truncate(err.Error(), 200)
			results = append(results, res)
			continue
		}
		var nb, exp time.Time
		if d, ok := deadlines[p.PolicyID]; ok {
			nb, exp = d[0], d[1]
		} else {
			nb, exp = localWindow(p, set.ServerTime, now)
		}
		if !now.Before(exp) {
			res.Result = "expired_locally"
			results = append(results, res)
			continue
		}
		ap := activePolicy{pol: p, notBefore: nb, localExpiry: exp}
		if p.Kind == "exemption" {
			t.exempts = append(t.exempts, ap)
		} else {
			t.denies = append(t.denies, ap)
		}
		results = append(results, res)
	}
	sort.Slice(t.denies, func(i, j int) bool { return t.denies[i].pol.PolicyID < t.denies[j].pol.PolicyID })
	return t, results
}

// localWindow converts a policy's validity to the local clock without ever
// lengthening it.
func localWindow(p contract.GatewayPolicy, serverTime, localNow time.Time) (time.Time, time.Time) {
	exp := p.ExpiresAt
	if !serverTime.IsZero() {
		if rel := localNow.Add(p.ExpiresAt.Sub(serverTime)); rel.Before(exp) {
			exp = rel
		}
	}
	nb := p.NotBefore
	if !serverTime.IsZero() {
		nb = localNow.Add(p.NotBefore.Sub(serverTime))
	}
	return nb, exp
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Apply installs a set atomically, persists the cache and returns results.
func (e *Executor) Apply(set contract.PolicySet) ([]contract.PolicyApplyResult, error) {
	if set.Target != e.target || set.Format != contract.FormatPolicySet {
		return nil, errors.New("policy set is for another target or format")
	}
	now := e.now()
	e.Stats.SkewMillis.Store(now.Sub(set.ServerTime).Milliseconds())
	t, results := e.build(set, nil)
	deadlines := map[string][2]time.Time{}
	for _, ap := range append(append([]activePolicy{}, t.denies...), t.exempts...) {
		deadlines[ap.pol.PolicyID] = [2]time.Time{ap.notBefore, ap.localExpiry}
	}
	c := cacheFile{Format: cacheFormat, Target: e.target, Set: set, Deadlines: deadlines}
	c.MAC = e.cacheMAC(c)
	if err := writeAtomic(e.cachePath, c); err != nil {
		// Enforce anyway; a missing cache only matters after a restart
		// while the platform is down.
		e.log.Error("policy cache write failed", "error_class", fmt.Sprintf("%T", err))
	}
	e.current.Store(t)
	e.lastSet.Store(&set)
	e.Stats.SetsApplied.Add(1)
	e.Stats.LastAppliedRev.Store(set.SetRevision)
	for _, r := range results {
		if r.Result == "rejected" {
			e.Stats.Rejected.Add(1)
		}
	}
	return results, nil
}

func writeAtomic(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Decide implements capture.Decider. It runs in the request path, never
// blocks and never contacts the platform.
func (e *Executor) Decide(r *http.Request, path contract.PathResult, query contract.QueryResult) capture.Decision {
	t := e.current.Load()
	now := e.now()
	d := capture.Decision{Evaluated: true, SetRevision: t.revision}
	req := policy.Request{Method: r.Method, Path: path, Query: query, Headers: r.Header}
	exempted := map[string]bool{}
	for _, ap := range t.exempts {
		if now.Before(ap.notBefore) || !now.Before(ap.localExpiry) {
			continue
		}
		if matched, ind := policy.Matches(&ap.pol.Match, &req); matched {
			effect := "exempted"
			if ap.pol.Mode == contract.ModeSimulate {
				effect = "would_exempt"
			} else {
				exempted[ap.pol.ExemptsPolicy] = true
			}
			d.Matches = append(d.Matches, contract.PolicyMatch{PolicyID: ap.pol.PolicyID, Revision: ap.pol.Revision, ActionID: ap.pol.ActionID, Kind: "exemption", Mode: ap.pol.Mode, Effect: effect, Indeterminate: ind})
		}
	}
	if t.protected.Covers(&req) {
		return d
	}
	for _, ap := range t.denies {
		if now.Before(ap.notBefore) || !now.Before(ap.localExpiry) {
			continue
		}
		matched, ind := policy.Matches(&ap.pol.Match, &req)
		if !matched || exempted[ap.pol.PolicyID] {
			continue
		}
		if ap.pol.Mode == contract.ModeSimulate {
			d.Matches = append(d.Matches, contract.PolicyMatch{PolicyID: ap.pol.PolicyID, Revision: ap.pol.Revision, ActionID: ap.pol.ActionID, Kind: "deny", Mode: ap.pol.Mode, Effect: "would_deny", Indeterminate: ind})
			continue
		}
		d.Matches = append(d.Matches, contract.PolicyMatch{PolicyID: ap.pol.PolicyID, Revision: ap.pol.Revision, ActionID: ap.pol.ActionID, Kind: "deny", Mode: ap.pol.Mode, Effect: "denied", Indeterminate: ind})
		if d.Deny == nil {
			d.Deny = &capture.Deny{Status: ap.pol.DenyStatus, PolicyID: ap.pol.PolicyID, Revision: ap.pol.Revision, ActionID: ap.pol.ActionID}
		}
	}
	return d
}

// Installed returns the installed set revision and active policy count.
func (e *Executor) Installed() (uint64, int) {
	t := e.current.Load()
	now := e.now()
	n := 0
	for _, ap := range append(append([]activePolicy{}, t.denies...), t.exempts...) {
		if now.Before(ap.localExpiry) {
			n++
		}
	}
	return t.revision, n
}

// Run syncs with the platform until ctx ends.
func (e *Executor) Run(ctx context.Context) {
	backoff := 200 * time.Millisecond
	for ctx.Err() == nil {
		if e.pendingAck.Load() {
			if set := e.lastSet.Load(); set != nil {
				_, results := e.build(*set, nil)
				// A stale_revision refusal means the platform already holds
				// a newer receipt; this one is obsolete.
				if err := e.ack(ctx, *set, results); err == nil || apiclient.Code(err) == contract.ErrStaleRevision {
					e.pendingAck.Store(false)
				}
			}
		}
		after := e.current.Load().revision
		set, err := e.client.PolicySet(ctx, after, 25*time.Second)
		if err != nil {
			e.Stats.Connected.Store(false)
			if ctx.Err() == nil {
				e.log.Warn("policy sync failed; continuing to enforce the installed set until leases end", "error", errClass(err))
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 200 * time.Millisecond
		e.Stats.Connected.Store(true)
		if set.SetRevision == after && !e.pendingAck.Load() && e.lastSet.Load() != nil {
			continue
		}
		results, err := e.Apply(set)
		if err != nil {
			e.log.Error("policy set rejected", "error", err.Error())
			continue
		}
		e.pendingAck.Store(e.ack(ctx, set, results) != nil)
	}
}

func (e *Executor) ack(ctx context.Context, set contract.PolicySet, results []contract.PolicyApplyResult) error {
	if results == nil {
		results = []contract.PolicyApplyResult{}
	}
	now := e.now()
	err := e.client.Ack(ctx, contract.ExecutorAck{Format: contract.FormatExecutorAck, Target: e.target, SetRevision: set.SetRevision, AppliedAt: now, GatewayClock: now, Results: results})
	if err == nil {
		e.Stats.LastAckNanos.Store(now.UnixNano())
	}
	return err
}

func errClass(err error) string {
	if code := apiclient.Code(err); code != "" {
		return string(code)
	}
	return fmt.Sprintf("%T", err)
}
