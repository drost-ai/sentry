package action_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
	"github.com/drost-ai/sentry/internal/testenv"
)

func unkeyedDigest(r *contract.ActionRequest) string {
	data, _ := json.Marshal(r)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// legacyCatalog rewrites the target configuration and the records of the
// given actions into the encodings of builds before the PF-12 custody
// corrections (b106c26): policy revisions as plain JSON under the same key
// (Tx.Put), the request in plaintext in the action record with an unkeyed
// SHA-256 request digest and the idempotency entry bound to it, no impact
// basis, labeled samples in plaintext, no unknown-impact waiver field, and
// no upgrade marker. mutate may change an action record further.
func legacyCatalog(t *testing.T, env *testenv.Env, target string, mutate func(id string, rec map[string]any), ids ...string) {
	t.Helper()
	err := env.Store().Update(func(tx *store.Tx) error {
		for _, id := range ids {
			a, found, err := action.LookupTx(tx, id)
			if err != nil || !found {
				return fmt.Errorf("lookup %s: %v", id, err)
			}
			pol, found, err := action.PolicyOfTx(tx, a)
			if err != nil || !found {
				return fmt.Errorf("policy of %s: %v", id, err)
			}
			if err := tx.Put("policy_revisions", fmt.Sprintf("%s\x00%08d", pol.PolicyID, pol.Revision), pol); err != nil {
				return err
			}
			var rec map[string]any
			if err := json.Unmarshal(tx.GetRaw("actions", id), &rec); err != nil {
				return err
			}
			digest := unkeyedDigest(a.Request)
			delete(rec, "sealed_request")
			delete(rec, "impact_basis")
			rec["request"], rec["request_digest"] = a.Request, digest
			if mutate != nil {
				mutate(id, rec)
			}
			if err := tx.Put("actions", id, rec); err != nil {
				return err
			}
			if err := tx.Put("action_idempotency", a.Owner+"\x00"+a.Request.IdempotencyKey, map[string]string{"action_id": id, "digest": digest}); err != nil {
				return err
			}
		}
		cfg, err := targets.Get(tx, target)
		if err != nil {
			return err
		}
		var legacy map[string]any
		data, _ := json.Marshal(cfg)
		json.Unmarshal(data, &legacy)
		delete(legacy["limits"].(map[string]any), "max_unknown_impact_controls")
		if err := tx.Put("target_configs", cfg.Target, legacy); err != nil {
			return err
		}
		return tx.Delete("action_migrations", "sealed-records")
	})
	if err != nil {
		t.Fatal(err)
	}
}

// liveRecords returns every stored value of the buckets that hold action,
// policy and target records.
func liveRecords(t *testing.T, env *testenv.Env) map[string][][]byte {
	t.Helper()
	out := map[string][][]byte{}
	env.Store().View(func(tx *store.Tx) error {
		for _, b := range []string{"actions", "policy_revisions", "target_configs", "action_idempotency", "impact_previews"} {
			tx.ForEach(b, "", "", func(_ string, raw []byte) error {
				out[b] = append(out[b], append([]byte(nil), raw...))
				return nil
			})
		}
		return nil
	})
	return out
}

// PF-12 R2-02: a catalog written before the custody corrections is upgraded
// once, at start and before serving. Active controls stay in force with the
// same policy, a historical set revision restores, idempotency keys replay
// to the same action, and no live record keeps legacy plaintext or unkeyed
// digests. A second start does not upgrade again.
func TestLegacyCatalogIsUpgradedBeforeServing(t *testing.T) {
	const (
		literal   = "legacy-private-literal-5d73a1"
		sampleVal = "legacy-sample-secret-5d73a1"
		probePath = "/legacy-private-probe-path-5d73a1"
	)
	w := newWorld(t, nil, nil)
	w.env.StopGateway()
	cfg := targetConfig("demo-web")
	cfg.Revision = 1
	cfg.Samples = append(cfg.Samples, contract.CanarySample{ID: "benign-root", Label: "benign", Method: "GET", Path: "/", Headers: map[string][]string{"X-Legacy-Sample": {sampleVal}}})
	configure(t, w.env, cfg)
	r, active := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "equals", Value: literal}}}})
	if r.status != 201 {
		t.Fatalf("active control: %d %s", r.status, r.body)
	}
	r, historical := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
	if r.status != 201 {
		t.Fatalf("historical control: %d %s", r.status, r.body)
	}
	both := w.set(t)
	if r := call(t, w.env, w.tok("defender"), "POST", "/v1/actions/"+historical.ActionID+"/revoke", contract.RevokeRequest{Reason: "before upgrade"}); r.status != 200 {
		t.Fatalf("revoke: %d %s", r.status, r.body)
	}
	before := w.set(t)

	legacyCatalog(t, w.env, "demo-web", func(id string, rec map[string]any) {
		if id == historical.ActionID {
			rec["verification"] = contract.Verification{Format: contract.FormatVerification, State: "failed", Method: "gateway_http_probe",
				Probes: []contract.ProbeObservation{{ProbeID: contract.NewID("pb"), Kind: "match", Expected: "deny", SentryDecision: "none",
					Error: `Get "http://127.0.0.1:9` + probePath + `?q=1": dial tcp 127.0.0.1:9: connect: connection refused`}}}
		}
	}, active.ActionID, historical.ActionID)
	legacy := liveRecords(t, w.env)
	if !bytes.Contains(bytes.Join(legacy["actions"], nil), []byte(literal)) || !bytes.Contains(bytes.Join(legacy["target_configs"], nil), []byte(sampleVal)) {
		t.Fatal("fixture is not in the legacy plaintext form")
	}
	w.env.StopPlatform()
	w.env.StartPlatform()
	if !strings.Contains(w.env.PlatformLogs.String(), `"catalog upgraded"`) {
		t.Fatalf("upgrade not logged: %s", w.env.PlatformLogs.String())
	}

	// Live records hold only sealed values and keyed digests.
	live := liveRecords(t, w.env)
	for bucket, values := range live {
		for _, raw := range values {
			for _, secret := range []string{literal, sampleVal, probePath, unkeyedDigest(active.Request), unkeyedDigest(historical.Request)} {
				if bytes.Contains(raw, []byte(secret)) {
					t.Errorf("%s keeps legacy value %q after the upgrade", bucket, secret)
				}
			}
		}
	}
	for _, raw := range live["policy_revisions"] {
		if !store.IsSealedValue(raw) {
			t.Errorf("policy revision not sealed: %.40q", raw)
		}
	}
	if len(live["impact_previews"]) != 0 {
		t.Errorf("%d legacy previews kept", len(live["impact_previews"]))
	}

	// The active control stays in force, unchanged; nothing was revoked.
	if got := w.action(t, active.ActionID); !contract.IsActiveState(got.State) || got.ImpactBasis != "measured" {
		t.Fatalf("active control after upgrade: %s %q basis %q", got.State, got.EndReason, got.ImpactBasis)
	}
	if after := w.set(t); after.SetRevision != before.SetRevision || len(after.Policies) != 1 || after.Policies[0].PolicyID != active.PolicyID {
		t.Fatalf("set changed across the upgrade: %+v vs %+v", before, after)
	}
	// The same request under the same key resolves to the same action.
	again := call(t, w.env, w.tok("defender"), "POST", "/v1/actions", active.Request)
	var replay contract.Action
	json.Unmarshal(again.body, &replay)
	if replay.ActionID != active.ActionID {
		t.Fatalf("idempotent replay after the upgrade: %d %s", again.status, again.body)
	}
	changed := *active.Request
	changed.DurationSeconds = 300
	if r := call(t, w.env, w.tok("defender"), "POST", "/v1/actions", changed); r.code() != contract.ErrIdempotencyConflict {
		t.Fatalf("changed request under an upgraded key: %d %s", r.status, r.body)
	}
	// The probe error keeps its cause without the URL.
	if got := w.action(t, historical.ActionID); got.Verification == nil || got.Verification.Probes[0].Error != "dial tcp 127.0.0.1:9: connect: connection refused" {
		t.Fatalf("legacy probe error after upgrade: %+v", got.Verification)
	}
	// Labeled samples were kept and still apply.
	tr := call(t, w.env, w.env.AdminToken, "GET", "/v1/admin/targets/demo-web", nil)
	if tr.status != 200 || !bytes.Contains(tr.body, []byte(sampleVal)) {
		t.Fatalf("target samples after upgrade: %d %s", tr.status, tr.body)
	}
	// A historical set revision written in the legacy form restores.
	var res contract.RecoveryResult
	if err := w.env.AdminClient().Do(context.Background(), "POST", "/v1/admin/recovery/restore-policy-set", contract.RecoveryRequest{Target: "demo-web", Reason: "restore after upgrade", SetRevision: both.SetRevision}, &res); err != nil {
		t.Fatal(err)
	}
	restored := map[string]bool{}
	for _, p := range w.set(t).Policies {
		restored[p.PolicyID] = true
	}
	if !restored[historical.PolicyID] || !restored[active.PolicyID] {
		t.Fatalf("restore of a legacy revision: %+v", res)
	}
	// The upgrade is versioned: it ran once.
	if rep, err := w.env.Platform.Actions.UpgradeCatalog(); err != nil || rep.Ran {
		t.Fatalf("second upgrade: %+v %v", rep, err)
	}
}

// Upgraded controls are revalidated under the current contract: a control
// admitted with unknown impact before the target waiver existed is not
// grandfathered by the upgrade.
func TestUpgradeDoesNotGrandfatherUnknownImpact(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	cfg := targetConfig("demo-web")
	cfg.Limits.MaxUnknownImpactControls = 1
	configure(t, env, cfg)
	g := grant(t, env, "defender", func(g *contract.GrantSpec) { g.Constraints.OnInsufficientBaseline = "allow" })
	get(t, env, "/api/search?q=probe", "X-Synthetic-Scanner", "1")
	ids := env.WaitObservations(1, 10*time.Second)
	w := &world{env: env, g1: g, attackID: ids[0], allIDs: ids}
	env.StopGateway()
	r, a := w.attempt(t, attempt{token: w.tok("defender"), grant: g, deny: denyPredicate()})
	if r.status != 201 || a.ImpactBasis != "unknown_waived" {
		t.Fatalf("unknown-impact control: %d %s", r.status, r.body)
	}
	legacyCatalog(t, env, "demo-web", nil, a.ActionID) // the legacy form has no waiver
	env.StopPlatform()
	env.StartPlatform()
	got := w.action(t, a.ActionID)
	if got.State != contract.StateRevoking || got.ImpactBasis != "unknown_waived" || !strings.Contains(got.EndReason, "unknown impact") {
		t.Fatalf("legacy unknown-impact control after upgrade: %s basis %q %q", got.State, got.ImpactBasis, got.EndReason)
	}
}

// A record that is neither sealed nor a well-formed legacy record stops the
// upgrade: the platform does not start and the catalog is unchanged. After
// an upgrade, readers never fall back to plaintext.
func TestUnrecognizedCatalogRecordStopsTheUpgrade(t *testing.T) {
	w := newWorld(t, nil, nil)
	w.env.StopGateway()
	r, a := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
	r2, planted := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "root"}, Headers: []contract.FieldCondition{{Name: "x-other", Op: "present"}}}})
	if r.status != 201 || r2.status != 201 {
		t.Fatalf("controls: %d %s / %d %s", r.status, r.body, r2.status, r2.body)
	}
	// After the upgrade marker is set, a planted legacy record is refused,
	// not read as plaintext.
	if err := w.env.Store().Update(func(tx *store.Tx) error {
		pol, _, err := action.PolicyOfTx(tx, planted)
		if err != nil {
			return err
		}
		return tx.Put("policy_revisions", fmt.Sprintf("%s\x00%08d", pol.PolicyID, pol.Revision), pol)
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.env.Store().View(func(tx *store.Tx) error {
		_, _, err := action.PolicyOfTx(tx, planted)
		return err
	}); err == nil || !strings.Contains(err.Error(), "failed authentication") {
		t.Fatalf("a plaintext policy revision was read after the upgrade: %v", err)
	}

	legacyCatalog(t, w.env, "demo-web", nil, a.ActionID)
	if err := w.env.Store().Update(func(tx *store.Tx) error {
		return tx.PutRaw("policy_revisions", "po_unrecognized\x0000000001", []byte("not a policy"))
	}); err != nil {
		t.Fatal(err)
	}
	pcfg := w.env.PlatformCfg
	w.env.StopPlatform()
	if p, err := platform.Open(pcfg, slog.New(slog.NewJSONHandler(io.Discard, nil))); err == nil {
		p.Close()
		t.Fatal("platform started on a catalog it could not upgrade")
	} else if !strings.Contains(err.Error(), "po_unrecognized") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("refusal: %v", err)
	}
	st, err := store.Open(store.Options{Dir: pcfg.Path(pcfg.StateDir), KeyFile: pcfg.Path(pcfg.KeyFile), Installation: pcfg.Installation})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.View(func(tx *store.Tx) error {
		if tx.GetRaw("action_migrations", "sealed-records") != nil {
			t.Error("upgrade marker written by a refused upgrade")
		}
		if raw := tx.GetRaw("actions", a.ActionID); !bytes.Contains(raw, []byte(`"request":{`)) {
			t.Errorf("refused upgrade changed a legacy record: %.80s", raw)
		}
		return nil
	})
}
