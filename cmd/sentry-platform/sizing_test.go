package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform/sizing"
)

const (
	testGatewayV2 = "drost.sentry.gateway-observation-minute.v2"
	testSensorV2  = "drost.sentry.sensor-observation-minute.v2"
	testSensorV1  = "drost.sentry.sensor-observation-minute.v1"
)

func sizingCommand(t *testing.T, name string, args ...string) ([]byte, error) {
	t.Helper()
	if binary := os.Getenv("SENTRY_TEST_SIZING_PLATFORM_BINARY"); binary != "" {
		out, err := exec.CommandContext(t.Context(), binary, append([]string{name}, args...)...).CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("%w: %s", err, out)
		}
		return out, nil
	}
	var stdout, stderr bytes.Buffer
	run := sizingCollect
	if name == "sizing-report" {
		run = sizingReport
	}
	if err := run(args, &stdout, &stderr); err != nil {
		return nil, fmt.Errorf("%w: %s", err, stderr.String())
	}
	return stdout.Bytes(), nil
}

func sizingWrite(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func syntheticMinutePath(src sizing.Input, at int64) string {
	return filepath.Join(src.Directory, fmt.Sprintf("minute-%04d.json", at/60%1440))
}

func sizingGatewayFixture(src sizing.Input, at int64, arrivals [60]uint64) map[string]any {
	var total uint64
	for _, n := range arrivals {
		total += n
	}
	type bucket struct {
		Exchanges         uint64     `json:"exchanges"`
		RequestBytes      uint64     `json:"request_bytes"`
		ResponseBytes     uint64     `json:"response_bytes"`
		RequestHistogram  [64]uint64 `json:"request_bytes_histogram"`
		ResponseHistogram [64]uint64 `json:"response_bytes_histogram"`
	}
	var buckets [3][3]bucket
	buckets[0][1].Exchanges = total
	buckets[0][1].RequestBytes, buckets[0][1].ResponseBytes = total*4096, total*4096
	buckets[0][1].RequestHistogram[13], buckets[0][1].ResponseHistogram[13] = total, total
	return map[string]any{"format": testGatewayV2, "activation": "observing", "minute_start_unix": at, "sessions": 1, "partial": false,
		"scope": map[string]string{"installation": "synthetic", "target": src.Gateway.Target,
			"route_id": src.Gateway.Route, "config_sha256": src.ConfigSHA256},
		"requests_by_second": arrivals, "buckets": buckets}
}

func sizingSensorFixture(src sizing.Input, at int64, events [60]uint64, coverage string, legacy bool) map[string]any {
	var total uint64
	var logBytes [60]uint64
	row := src.Sensor.Sources[0]
	for i, n := range events {
		total += n
		if row.Plane == contract.PlaneLog {
			logBytes[i] = 4 * n
		}
	}
	kind := contract.SensorLogFragment
	if row.Plane == contract.PlaneAudit {
		kind = contract.SensorAudit
	}
	totalBytes := uint64(0)
	if row.Plane == contract.PlaneLog {
		totalBytes = 4 * total
	}
	count := map[string]any{"kind": kind, "events": total, "log_bytes": totalBytes}
	joined := map[string]any{"kind": contract.SensorLogRecord, "events": 0, "log_bytes": 0}
	format := testSensorV1
	if !legacy {
		format = testSensorV2
		count["events_by_second"], count["log_bytes_by_second"] = events, logBytes
		joined["events_by_second"], joined["log_bytes_by_second"] = [60]uint64{}, [60]uint64{}
	}
	counts := []any{count}
	if row.Plane == contract.PlaneLog {
		counts = append(counts, joined)
	}
	result := map[string]any{"format": format, "activation": "observing", "minute_start_unix": at, "sessions": 1, "partial": false,
		"scope": map[string]string{"installation": "synthetic", "cluster": src.Sensor.Cluster,
			"node_uid": src.Sensor.NodeUID, "config_sha256": src.ConfigSHA256},
		"sources": []any{map[string]any{"target": row.Target, "plane": row.Plane, "source": row.Source,
			"coverage": coverage, "indeterminate": coverage != "observed", "counts": counts}}}
	if !legacy {
		result["time_basis"] = "counted_at_utc"
		result["timing_unknown"] = false
	}
	return result
}

func fixtureInput(t *testing.T, root string, id string, gateway *sizing.GatewayScope, sensor *sizing.SensorScope) sizing.Input {
	t.Helper()
	dir := filepath.Join(root, id)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return sizing.Input{ID: id, Directory: dir, ConfigSHA256: strings.Repeat("a", 64), Gateway: gateway, Sensor: sensor}
}

func sizingTestPlan(t *testing.T, root string, p sizing.Plan) (string, string, string, sizing.Review) {
	t.Helper()
	planPath, reviewPath, state := filepath.Join(root, "plan.json"), filepath.Join(root, "review.json"), filepath.Join(root, "state")
	sizingWrite(t, planPath, p)
	localRetention, archiveRetention := uint64(3600), uint64(86400)
	review := sizing.Review{Format: sizing.ReviewFormat,
		Retention: sizing.Retention{RawSeconds: &localRetention, DerivedSeconds: &localRetention,
			ArchiveSeconds: &archiveRetention, IncidentProtectionSeconds: &localRetention}}
	for i := 0; i < p.Days; i++ {
		review.RepresentativeDays = append(review.RepresentativeDays, time.Unix(p.StartUnix+int64(i)*86400, 0).UTC().Format(time.DateOnly))
	}
	sizingWrite(t, reviewPath, review)
	return planPath, reviewPath, state, review
}

func collectSizingFixture(t *testing.T, plan, state string) sizing.Collection {
	t.Helper()
	data, err := sizingCommand(t, "sizing-collect", "-plan", plan, "-state-dir", state)
	if err != nil {
		t.Fatal(err)
	}
	var result sizing.Collection
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func readSizingFixture(t *testing.T, plan, review, state string) sizing.Report {
	t.Helper()
	data, err := sizingCommand(t, "sizing-report", "-plan", plan, "-review", review, "-state-dir", state)
	if err != nil {
		t.Fatal(err)
	}
	var result sizing.Report
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestPlatformSizingSevenDayRolloverAndReimports(t *testing.T) {
	root := t.TempDir()
	start := time.Date(2025, 1, 6, 0, 0, 0, 0, time.UTC).Unix()
	const minutes, streams, days, activeMinute = 1440, 4, 7, 81
	cluster := contract.ClusterIncarnation("synthetic", "9d2643e6-2801-41b6-815c-f53dc14edde8")
	logSource := []sizing.SensorBinding{{Target: "web", Plane: contract.PlaneLog, Source: "sentry-cri"}}
	plan := sizing.Plan{Format: sizing.PlanFormat, Installation: "synthetic", StartUnix: start, Days: days, Sources: []sizing.Input{
		fixtureInput(t, root, "gateway-a", &sizing.GatewayScope{Target: "web", Route: "a"}, nil),
		fixtureInput(t, root, "gateway-b", &sizing.GatewayScope{Target: "web", Route: "b"}, nil),
		fixtureInput(t, root, "sensor-a", nil, &sizing.SensorScope{Cluster: cluster, NodeUID: "2e98199c-4708-415c-bb8f-fd7322eb5a14", Sources: logSource}),
		fixtureInput(t, root, "sensor-b", nil, &sizing.SensorScope{Cluster: cluster, NodeUID: "2e98199c-4708-415c-bb8f-fd7322eb5a15", Sources: logSource}),
	}}
	planPath, reviewPath, state, review := sizingTestPlan(t, root, plan)
	activity := [streams][60]uint64{{17: 40, 18: 10}, {17: 30, 18: 30}, {17: 480, 18: 50}, {17: 200, 18: 250}}
	const missedDay, missedMinute, missedSource = 2, 91, 3
	for day := range days {
		for m := range minutes {
			at := start + int64(day*minutes+m)*60
			for i, src := range plan.Sources {
				if day == missedDay && m == missedMinute && i == missedSource {
					// The old ring slot is still present; the missed
					// day's snapshot is unavailable after rollover.
					continue
				}
				var bins [60]uint64
				if m == activeMinute {
					bins = activity[i]
				}
				var value map[string]any
				if src.Gateway != nil {
					value = sizingGatewayFixture(src, at, bins)
				} else {
					value = sizingSensorFixture(src, at, bins, "observed", false)
				}
				sizingWrite(t, syntheticMinutePath(src, at), value)
			}
		}
		imported := collectSizingFixture(t, planPath, state)
		want := uint64(streams * minutes)
		if day == missedDay {
			want--
		}
		if imported.Inserted != want || imported.Replaced != 0 || imported.Conflicts != 0 {
			t.Fatalf("day %d collection: %+v", day, imported)
		}
		if day == 0 && collectSizingFixture(t, planPath, state).Duplicate != streams*minutes {
			t.Fatal("a restarted duplicate import changed the stored week")
		}
	}
	gap := readSizingFixture(t, planPath, reviewPath, state)
	if gap.Verdict != "insufficient_coverage" || gap.Envelope != nil || gap.CompleteRepresentativeDays != 6 ||
		gap.Days[missedDay].Sources[missedSource].MissingMinutes != 1 || !gap.Days[0].Complete {
		t.Fatal("an overwritten gap was admitted as representative")
	}

	// Recover a separately retained private copy of the missed quiet minute,
	// importing it through the same path after the ring has rolled over.
	at := start + int64(missedDay*minutes+missedMinute)*60
	src := plan.Sources[missedSource]
	retained := src
	retained.Directory = filepath.Join(root, "retained-copy")
	if err := os.Mkdir(retained.Directory, 0700); err != nil {
		t.Fatal(err)
	}
	sizingWrite(t, syntheticMinutePath(retained, at), sizingSensorFixture(retained, at, [60]uint64{}, "observed", false))
	plan.Sources[missedSource] = retained
	sizingWrite(t, planPath, plan)
	if got := collectSizingFixture(t, planPath, state); got.Inserted != 1 || got.Replaced != 0 {
		t.Fatalf("retained snapshot recovery: %+v", got)
	}
	plan.Sources[missedSource] = src
	sizingWrite(t, planPath, plan)
	rep := readSizingFixture(t, planPath, reviewPath, state)
	if rep.Verdict != "indeterminate" || rep.CompleteRepresentativeDays != 7 || rep.Envelope == nil ||
		rep.Envelope.Seconds != days*86400 || rep.Envelope.HTTPArrivals.PeakPerSecond != 70 ||
		rep.Envelope.SensorEvents.PeakPerSecond != 680 || rep.Envelope.SensorLogBytes.PeakPerSecond != 2720 ||
		rep.Envelope.HTTPArrivals.PeakPerMinute != 110 || rep.Envelope.SensorEvents.PeakPerMinute != 980 ||
		rep.Observed.HTTPArrivals != 770 || rep.Observed.SensorEvents != 6860 || rep.Observed.SensorLogBytes != 27440 ||
		rep.Envelope.OpenExchangesUpperBound != 0 || rep.Envelope.Targets != 1 || rep.Envelope.Nodes != 2 ||
		rep.Storage.CatalogBytes != nil || rep.Storage.WALBytes != nil || rep.Storage.ArchiveBytes != nil ||
		rep.Calibration.ReferenceProfile != "capacity-4c8g-r1" || rep.Calibration.EvidenceSHA256 == "" ||
		rep.RetentionAssessment != "reference_local_horizons_match_archive_sizing_unknown" {
		t.Fatalf("week did not account by aligned seconds or preserve unknowns: %+v", rep.Envelope)
	}
	for _, day := range rep.Days {
		for _, source := range day.Sources {
			if source.QuietMinutes != 1439 {
				t.Fatalf("quiet seconds were confused with absent minutes: %+v", source)
			}
		}
	}
	review.GrowthPercent = 50
	sizingWrite(t, reviewPath, review)
	over := readSizingFixture(t, planPath, reviewPath, state)
	if over.Verdict != "does_not_fit" || over.ReviewSHA256 == rep.ReviewSHA256 || len(over.ReferenceRates) != 2 ||
		over.ReferenceRates[0].Excess != 5 || over.ReferenceRates[1].Excess != 255 {
		t.Fatalf("growth-adjusted reference over-capacity screen: %+v", over.ReferenceRates)
	}

	// A clean restart appends to the producer's cumulative same-minute
	// snapshot. Import the newer one, then replay the older generation.
	at = start + int64(6*minutes+activeMinute)*60
	src = plan.Sources[0]
	newBins := activity[0]
	newBins[17] += 7
	newer := sizingGatewayFixture(src, at, newBins)
	newer["sessions"], newer["partial"] = 2, true
	sizingWrite(t, syntheticMinutePath(src, at), newer)
	if got := collectSizingFixture(t, planPath, state); got.Replaced != 1 {
		t.Fatalf("cumulative session update: %+v", got)
	}
	sizingWrite(t, syntheticMinutePath(src, at), sizingGatewayFixture(src, at, activity[0]))
	if got := collectSizingFixture(t, planPath, state); got.Stale != 1 {
		t.Fatalf("old cumulative replay: %+v", got)
	}
	after := readSizingFixture(t, planPath, reviewPath, state)
	if after.Envelope != nil || after.Observed.HTTPArrivals != 777 || after.Days[6].Sources[0].PartialMinutes != 1 {
		t.Fatal("restart double-counted a cumulative snapshot or promoted partial coverage")
	}
	conflict := maps.Clone(newer)
	conflict["clock_regressions"] = 1
	sizingWrite(t, syntheticMinutePath(src, at), conflict)
	if got := collectSizingFixture(t, planPath, state); got.Conflicts != 1 {
		t.Fatalf("same-session conflict: %+v", got)
	}
	after = readSizingFixture(t, planPath, reviewPath, state)
	if after.Observed.HTTPArrivals != 777 || after.Days[6].Sources[0].ConflictMinutes != 1 || after.Envelope != nil {
		t.Fatal("same-session conflict altered the accepted counts or qualified coverage")
	}
}

func TestPlatformSizingSeparatesLegacyProviderMissingAndQuiet(t *testing.T) {
	root := t.TempDir()
	start := time.Date(2025, 1, 6, 0, 0, 0, 0, time.UTC).Unix()
	cluster := contract.ClusterIncarnation("synthetic", "9d2643e6-2801-41b6-815c-f53dc14edde8")
	gateway := fixtureInput(t, root, "a-gateway", &sizing.GatewayScope{Target: "web", Route: "ordinary"}, nil)
	legacy := fixtureInput(t, root, "b-legacy", nil, &sizing.SensorScope{Cluster: cluster,
		NodeUID: "2e98199c-4708-415c-bb8f-fd7322eb5a14",
		Sources: []sizing.SensorBinding{{Target: "web", Plane: "log", Source: "sentry-cri"}}})
	provider := fixtureInput(t, root, "c-provider", nil, &sizing.SensorScope{Cluster: cluster,
		Sources: []sizing.SensorBinding{{Target: "web", Plane: "audit", Source: "sentry-cloudwatch"}}})
	plan := sizing.Plan{Format: sizing.PlanFormat, Installation: "synthetic", StartUnix: start, Days: 7,
		Sources: []sizing.Input{gateway, legacy, provider}}
	p, review, state, _ := sizingTestPlan(t, root, plan)
	sizingWrite(t, syntheticMinutePath(gateway, start), sizingGatewayFixture(gateway, start, [60]uint64{}))
	sizingWrite(t, syntheticMinutePath(legacy, start), sizingSensorFixture(legacy, start, [60]uint64{17: 3}, "observed", true))
	sizingWrite(t, syntheticMinutePath(provider, start), sizingSensorFixture(provider, start, [60]uint64{17: 2}, "unavailable", false))
	sizingWrite(t, syntheticMinutePath(provider, start+60), sizingSensorFixture(provider, start+60, [60]uint64{}, "missing", false))
	if got := collectSizingFixture(t, p, state); got.Inserted != 4 {
		t.Fatalf("fixture collection: %+v", got)
	}
	result := readSizingFixture(t, p, review, state)
	rows := result.Days[0].Sources
	if result.Envelope != nil || rows[0].QuietMinutes != 1 || rows[0].MissingMinutes != 1439 || rows[1].LegacyMinutes != 1 ||
		rows[1].QuietMinutes != 0 || rows[2].ProviderUncertainMinutes != 2 || rows[2].UnavailableMinutes != 1 ||
		rows[2].MissingMinutes != 1439 || result.Observed.SensorEvents != 5 || result.Observed.SensorLogBytes != 12 {
		t.Fatal("report confused quiet, missing, legacy or provider-uncertain coverage")
	}
	malformed := sizingGatewayFixture(gateway, start+60, [60]uint64{})
	malformed["forbidden_fixture_marker"] = "PRIVATE_PAYLOAD_CANARY"
	sizingWrite(t, syntheticMinutePath(gateway, start+60), malformed)
	if _, err := sizingCommand(t, "sizing-collect", "-plan", p, "-state-dir", state); err == nil ||
		strings.Contains(err.Error(), "PRIVATE_PAYLOAD_CANARY") || strings.Contains(err.Error(), "forbidden_fixture_marker") {
		t.Fatal("untyped payload was accepted or echoed")
	}
	delete(malformed, "forbidden_fixture_marker")
	delete(malformed, "partial")
	sizingWrite(t, syntheticMinutePath(gateway, start+60), malformed)
	if _, err := sizingCommand(t, "sizing-collect", "-plan", p, "-state-dir", state); err == nil {
		t.Fatal("omitted coverage flag qualified an ambiguous gateway minute")
	}
	data, err := os.ReadFile(filepath.Join(state, "sizing.db"))
	if err != nil || bytes.Contains(data, []byte("PRIVATE_PAYLOAD_CANARY")) {
		t.Fatal("untyped payload leaked into the sizing database")
	}
}
