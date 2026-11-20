package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/platform/sizing"
	"github.com/drost-ai/sentry/internal/platform/sizing/contract"
)

func TestNewCustomerPlanObservesAndLegacyStatePreservesCapture(t *testing.T) {
	path := writeCustomerProfileFixture(t, false, nil)
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if !p.observing() || plan.Activation != ActivationObserving || plan.Catalog != nil || plan.Archive != nil {
		t.Fatalf("new installation did not plan observation: %s", plan.Activation)
	}
	var runtime composeManifest
	if err := json.Unmarshal(plan.ComposeManifest, &runtime); err != nil {
		t.Fatal(err)
	}
	collector := runtime.Services["sizing-collector"]
	if len(runtime.Services) != 2 || collector.NetworkMode != "none" || len(collector.Command) != 8 ||
		collector.Command[1] != "sizing-collect" || collector.Command[7] != "5m" {
		t.Fatalf("unexpected observing graph: %s", plan.ComposeManifest)
	}
	l := p.Layout()
	files := p.files()
	if len(p.networks()) != 1 || bytes.Contains(plan.ComposeManifest, []byte(p.runtimeNetworkName())) ||
		len(plan.Customer.Grants) != 0 {
		t.Fatal("observing plan includes a capture-only network or authority")
	}
	if _, ok := files[filepath.Join(l.Config, "platform.json")]; ok || len(files[l.observationPlan()]) == 0 ||
		p.GatewayConfig()["activation"] != ActivationObserving ||
		p.frontDoorConfig().Activation != ActivationObserving || p.restorationConfig().Activation != ActivationObserving {
		t.Fatal("the observing process configurations disagree with the plan")
	}
	if _, err := os.Stat(l.Root); !os.IsNotExist(err) {
		t.Fatal("planning created installation state")
	}

	legacy := writeCustomerProfile(t, nil)
	active, err := LoadProfile(legacy)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := BuildPlan(active)
	if err != nil {
		t.Fatal(err)
	}
	if ordinary.Activation != ActivationActive || active.observing() ||
		!bytes.Contains(ordinary.ComposeManifest, []byte("/state/gateway-state")) ||
		bytes.Contains(ordinary.ComposeManifest, []byte("sizing-collect")) {
		t.Fatal("an interrupted legacy installation was silently switched to observing")
	}
	spool := filepath.Join(active.Layout().GatewayState, "queued")
	if err := os.MkdirAll(filepath.Dir(spool), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spool, []byte("prior queued evidence"), 0600); err != nil {
		t.Fatal(err)
	}
	applied, err := applyProfile(active, nil, io.Discard)
	if err != nil || applied.Activation != ActivationActive {
		t.Fatalf("apply legacy configuration: %v", err)
	}
	if got, err := os.ReadFile(spool); err != nil || string(got) != "prior queued evidence" {
		t.Fatal("legacy reapply changed its queued evidence")
	}
}

func TestActivationRecomputesReportRefusesAndPreservesObserverAcrossReload(t *testing.T) {
	path := writeCustomerProfileFixture(t, false, nil)
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -8)
	cp := &Checkpoints{Format: CheckpointsFormat, Installation: p.Installation, Activation: ActivationObserving,
		ObservationStart: start.Unix(), Phase: PhasePreparing}
	if err := cp.save(p); err != nil {
		t.Fatal(err)
	}
	p, err = LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := applyProfile(p, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	cp.PlanDigest, cp.ReviewedDigest, cp.Phase = applied.Digest, applied.Digest, PhasePrepared
	if err := cp.save(p); err != nil {
		t.Fatal(err)
	}
	l := p.Layout()
	if _, err := os.Stat(filepath.Join(l.SecretsClients, "admin.token")); !os.IsNotExist(err) {
		t.Fatal("observing apply issued capture credentials")
	}
	gotPlan, err := p.observationCollectionPlan()
	if err != nil {
		t.Fatal(err)
	}
	gotPlan.Sources[0].Directory = l.observationMinutes()
	ctx := t.Context()
	reviewPath, reportPath := filepath.Join(t.TempDir(), "review.json"), filepath.Join(t.TempDir(), "report.json")
	review := sizing.Review{Format: sizing.ReviewFormat, GrowthPercent: new(uint64(0)), UnmeasuredPeaks: new(false)}
	put := func(path string, value any) {
		t.Helper()
		if err := os.WriteFile(path, renderJSON(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(reviewPath, review)
	if _, err := sizing.Collect(ctx, l.sizingState(), gotPlan, time.Now()); err != nil {
		t.Fatal(err)
	}
	inputs := ObservationReportInputs{ReviewPath: reviewPath, reportRunner: func(ctx context.Context, profile *Profile, request sizingcontract.ReportRequest) (sizing.Report, error) {
		return sizing.BuildReportRequest(ctx, profile.sizingStore(), bytes.NewReader(renderJSON(request)))
	}}
	deny := func(report sizing.Report, want string) {
		t.Helper()
		put(reportPath, report)
		err := AuthorizeActivation(ctx, p, applied, reportPath, inputs, p.Installation)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected refusal %q, got %v", want, err)
		}
	}
	before, err := os.ReadFile(l.checkpointsFile())
	if err != nil {
		t.Fatal(err)
	}
	ro, err := ObservationReport(ctx, p, inputs, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	deny(ro, "seven complete")
	stale := ro
	stale.GeneratedAt = time.Now().Add(-25 * time.Hour)
	deny(stale, "stale")
	tampered := ro
	tampered.Verdict = "fits"
	deny(tampered, "differs from current stored observations")

	writeQuietObservationWeek(t, gotPlan)
	for day := range 7 {
		review.RepresentativeDays = append(review.RepresentativeDays, start.AddDate(0, 0, day).Format(time.DateOnly))
	}
	put(reviewPath, review)
	complete, err := ObservationReport(ctx, p, inputs, time.Now())
	if err != nil || complete.CompleteRepresentativeDays != 7 || complete.Envelope == nil {
		t.Fatalf("complete report was not read through the installed scope: %v", err)
	}
	deny(complete, "no supported fit from current calibration")
	after, err := os.ReadFile(l.checkpointsFile())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("a refused activation changed the durable observing checkpoint")
	}
	reloaded, err := LoadProfile(path)
	if err != nil || !reloaded.observing() || reloaded.observationStart != start.Unix() {
		t.Fatalf("observation did not survive reload: %v", err)
	}
}

func writeQuietObservationWeek(t *testing.T, plan sizing.Plan) {
	t.Helper()
	source := plan.Sources[0]
	type bucket struct {
		RequestHistogram  [64]uint64 `json:"request_bytes_histogram"`
		ResponseHistogram [64]uint64 `json:"response_bytes_histogram"`
	}
	for day := range 7 {
		for minute := range 1440 {
			start := plan.StartUnix + int64(day*86400+minute*60)
			path := filepath.Join(source.Directory, fmt.Sprintf("minute-%04d.json", start/60%1440))
			data := renderJSON(map[string]any{
				"format":     "drost.sentry.gateway-observation-minute.v2",
				"activation": "observing", "minute_start_unix": start, "sessions": 1, "partial": false,
				"scope": map[string]string{"installation": plan.Installation, "target": source.Gateway.Target,
					"route_id": source.Gateway.Route, "config_sha256": source.ConfigSHA256},
				"requests_by_second": [60]uint64{}, "buckets": [3][3]bucket{},
			})
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := sizing.Collect(context.Background(), filepath.Join(filepath.Dir(source.Directory), "sizing-state"), plan, time.Now()); err != nil || got.Inserted != 1440 {
			t.Fatalf("day %d: %+v %v", day, got, err)
		}
	}
}

func TestObservationCollectorMountsAreExactAndReadOnly(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfileFixture(t, false, nil))
	if err != nil {
		t.Fatal(err)
	}
	l := p.Layout()
	for _, name := range []string{"exact", "wrong minute directory", "missing minute directory", "writable minute directory", "read-only store"} {
		t.Run(name, func(t *testing.T) {
			row := observationContainer{Project: p.composeProject(), Service: "sizing-collector", Mounts: map[string]observationMount{
				collectionPlanInContainer: {Source: l.observationPlan(), Type: "bind"},
				observationDirInContainer: {Source: l.observationMinutes(), Type: "bind"},
				sizingStateInContainer:    {Source: p.sizingStore(), Type: "bind", RW: true},
			}}
			switch name {
			case "wrong minute directory":
				row.Mounts[observationDirInContainer] = observationMount{Source: filepath.Join(l.Root, "wrong"), Type: "bind"}
			case "missing minute directory":
				delete(row.Mounts, observationDirInContainer)
			case "writable minute directory":
				row.Mounts[observationDirInContainer] = observationMount{Source: l.observationMinutes(), Type: "bind", RW: true}
			case "read-only store":
				row.Mounts[sizingStateInContainer] = observationMount{Source: p.sizingStore(), Type: "bind"}
			}
			if err := p.validateObservationPlacement([]observationContainer{row}, false); (err == nil) != (name == "exact") {
				t.Fatalf("%s validation: %v", name, err)
			}
		})
	}
}

func TestObservationRenewalPreservesExpiredStoreAndResumesPendingApply(t *testing.T) {
	path := writeCustomerProfileFixture(t, false, func(doc map[string]any) {
		doc["gateway"].(map[string]any)["capture_failure_policy"] = "evidence_required"
	})
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := now.Truncate(24*time.Hour).AddDate(0, 0, -21)
	cp := &Checkpoints{Format: CheckpointsFormat, Installation: p.Installation, Phase: PhasePreparing,
		Activation: ActivationObserving, ObservationStart: old.Unix()}
	if err := cp.save(p); err != nil {
		t.Fatal(err)
	}
	p, err = LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := applyProfile(p, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if applied.DesiredCaptureFailurePolicy != "evidence_required" || p.Gateway.CaptureFailurePolicy != "evidence_required" ||
		p.GatewayConfig()["capture_failure_policy"] != "availability_preferred" ||
		p.GatewayConfig()["activation"] != ActivationObserving {
		t.Fatal("observation replaced or silently claimed the desired active policy")
	}
	cp.Phase, cp.PlanDigest, cp.ReviewedDigest = PhasePrepared, applied.Digest, applied.Digest
	if err := cp.save(p); err != nil {
		t.Fatal(err)
	}
	oldPlan, err := p.observationCollectionPlan()
	if err != nil || oldPlan.StartUnix != old.Unix() {
		t.Fatalf("persisted old plan: %v", err)
	}
	oldPlan.Sources[0].Directory = p.Layout().observationMinutes()
	if _, err := sizing.Collect(t.Context(), p.sizingStore(), oldPlan, now); err != nil {
		t.Fatal(err)
	}
	oldDB := filepath.Join(p.sizingStore(), "sizing.db")
	before, err := os.ReadFile(oldDB)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var profile map[string]any
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	profile["observation_start"] = now.Format(time.DateOnly)
	profile["revision"] = 2
	if err := os.WriteFile(path, renderJSON(profile), 0600); err != nil {
		t.Fatal(err)
	}
	fresh, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	reviewed, err := BuildPlan(fresh)
	if err != nil || reviewed.ObservationStart != now.Truncate(24*time.Hour).Unix() ||
		fresh.sizingStore() == p.sizingStore() || fresh.previousObservationStore != p.sizingStore() ||
		!bytes.Contains(reviewed.ComposeManifest, []byte(fresh.sizingStore())) {
		t.Fatalf("reviewed next window did not retain the prior store: %v", err)
	}
	if _, err := os.Stat(fresh.sizingStore()); !os.IsNotExist(err) {
		t.Fatal("the renewed plan created its store before prepare")
	}
	// The applied record can advance before the final checkpoint.
	// Retrying the prepared change must reopen only the new epoch.
	cp.NextObservationStart, cp.Phase, cp.PlanDigest, cp.ReviewedDigest =
		reviewed.ObservationStart, PhasePreparing, reviewed.Digest, reviewed.Digest
	if err := cp.save(fresh); err != nil {
		t.Fatal(err)
	}
	updated, err := applyProfile(fresh, reviewed, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	resumed, err := LoadProfile(path)
	if err != nil || resumed.sizingStore() != fresh.sizingStore() {
		t.Fatalf("interrupted renewal could not be resumed: %v", err)
	}
	cp.ObservationStart, cp.ObservationStore, cp.NextObservationStart, cp.Phase, cp.PlanDigest =
		updated.ObservationStart, updated.ObservationStore, 0, PhasePrepared, updated.Digest
	if err := cp.save(resumed); err != nil {
		t.Fatal(err)
	}
	current, err := LoadProfile(path)
	if err != nil || current.sizingStore() != fresh.sizingStore() || current.previousObservationStore != "" {
		t.Fatalf("completed renewal did not reopen the new path: %v", err)
	}
	after, err := os.ReadFile(oldDB)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("renewal changed the old observation store")
	}
	// A recent report timestamp does not make old representative
	// observations fresh.
	if err := requireFreshObservations(sizing.Report{GeneratedAt: now, LatestSnapshotUnix: old.Unix(),
		Days: []sizing.DayCoverage{{Date: old.Format(time.DateOnly), Representative: true, Complete: true}}},
		now); err == nil || !strings.Contains(err.Error(), "stored observations are stale") {
		t.Fatalf("fresh generation masked stale observations: %v", err)
	}
}
