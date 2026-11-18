package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func measuredSensorMinute(t *testing.T, logs func(int) (int, string), execs func(int) int) sensorObservationMinute {
	t.Helper()
	base := time.Unix(1_800_000_000, 0).In(time.FixedZone("test offset", 31))
	seconds := 0
	o, _ := testSensorObservation(t, func() time.Time { return base.Add(time.Duration(seconds) * time.Second) })
	for seconds = 0; seconds <= 120; seconds++ {
		o.coverage(contract.PlaneLog, coverageObserved, fileSourceFreshness)
		o.coverage(contract.PlaneProcess, coverageObserved, fileSourceFreshness)
		if seconds < 60 || seconds >= 120 {
			continue
		}
		count, content := logs(seconds - 60)
		var records []*contract.SensorRecord
		for range count {
			records = append(records, &contract.SensorRecord{Identity: contract.EvidenceIdentity{Target: "one"},
				Kind: contract.SensorLogFragment, LogFrag: &contract.LogFragment{Content: []byte(content)}})
		}
		for range execs(seconds - 60) {
			records = append(records, &contract.SensorRecord{Identity: contract.EvidenceIdentity{Target: "one"}, Kind: contract.SensorProcessExec})
		}
		o.count(records, nil)
	}
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	report := savedSensorMinute(t, o, base.Add(time.Minute))
	if report.Partial || len(report.Sources) != 2 || report.Minute != base.Unix()+60 {
		t.Fatal("fixture did not produce a complete, aligned minute")
	}
	for _, source := range report.Sources {
		if source.Coverage != coverageObserved || source.Indeterminate {
			t.Fatal("fixture did not observe both sources through a complete minute")
		}
	}
	return report
}

func savedSensorMinute(t *testing.T, o *sensorObservation, at time.Time) sensorObservationMinute {
	t.Helper()
	var report sensorObservationMinute
	name := fmt.Sprintf("minute-%04d.json", at.Unix()/60%observationSlots)
	if err := readSensorObservation(filepath.Join(o.dir, name), &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func sensorCountOf(t *testing.T, report sensorObservationMinute, kind string) sensorObservationCount {
	t.Helper()
	for _, source := range report.Sources {
		for _, count := range source.Counts {
			if count.Kind == kind {
				return count
			}
		}
	}
	t.Fatalf("missing sensor count for %s", kind)
	return sensorObservationCount{}
}

func TestSensorObservationDistinguishesSteadyAndBurst(t *testing.T) {
	process := func(second int) int {
		if second == 17 {
			return 4
		}
		if second == 44 {
			return 1
		}
		return 0
	}
	steady := measuredSensorMinute(t, func(int) (int, string) { return 1, "four" }, process)
	burst := measuredSensorMinute(t, func(second int) (int, string) {
		if second == 17 {
			return 60, "four"
		}
		return 0, ""
	}, process)
	first, err := json.Marshal(steady.Sources)
	if err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(burst.Sources)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("60 four-byte fragments at 1/s and 60 in one second produced byte-identical source reports")
	}
	companion := measuredSensorMinute(t, func(second int) (int, string) {
		if second == 18 {
			return 3, "three"
		}
		return 0, ""
	}, func(int) int { return 0 })
	otherLog := sensorCountOf(t, companion, contract.SensorLogFragment)
	if otherLog.Events != 3 || otherLog.LogBytes != 15 || otherLog.EventsBySecond[18] != 3 || otherLog.LogBytesBySecond[18] != 15 {
		t.Fatal("companion CRI stream did not preserve its independent byte and event timing")
	}
	for _, fixture := range []struct {
		report              sensorObservationMinute
		burst               bool
		eventPeak, bytePeak uint64
	}{
		{steady, false, 5, 19},
		{burst, true, 64, 240},
	} {
		if fixture.report.TimeBasis != observationTimeBasis || fixture.report.TimingUnknown || fixture.report.Minute != companion.Minute {
			t.Fatal("fixture reports did not share a known UTC time basis")
		}
		log := sensorCountOf(t, fixture.report, contract.SensorLogFragment)
		kernel := sensorCountOf(t, fixture.report, contract.SensorProcessExec)
		if log.Events != 60 || log.LogBytes != 240 || kernel.Events != 5 || kernel.LogBytes != 0 {
			t.Fatal("per-second accounting changed exact minute totals")
		}
		var eventPeak, bytePeak uint64
		for second, events := range log.EventsBySecond {
			want := uint64(1)
			if fixture.burst {
				want = 0
				if second == 17 {
					want = 60
				}
			}
			if events != want || log.LogBytesBySecond[second] != 4*want ||
				kernel.EventsBySecond[second] != uint64(process(second)) || kernel.LogBytesBySecond[second] != 0 {
				t.Fatalf("counts or bytes at UTC second %d differ from the independent schedule", second)
			}
			eventPeak = max(eventPeak, events+kernel.EventsBySecond[second]+otherLog.EventsBySecond[second])
			bytePeak = max(bytePeak, log.LogBytesBySecond[second]+otherLog.LogBytesBySecond[second])
		}
		if eventPeak != fixture.eventPeak || bytePeak != fixture.bytePeak {
			t.Fatalf("aligned source peak = %d events/%d bytes, want %d/%d", eventPeak, bytePeak, fixture.eventPeak, fixture.bytePeak)
		}
	}
}

func TestSensorObservationMergesSecondBinsAcrossRestarts(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy_%t", legacy), func(t *testing.T) {
			base := time.Unix(1_800_000_000, 0).UTC()
			at := base.Add(17 * time.Second)
			now := func() time.Time { return at }
			o, a := testSensorObservation(t, now)
			o.count([]*contract.SensorRecord{{Identity: contract.EvidenceIdentity{Target: "one"},
				Kind: contract.SensorLogFragment, LogFrag: &contract.LogFragment{Content: []byte("four")}}}, map[string]uint64{"one": 1})
			if err := o.close(); err != nil {
				t.Fatal(err)
			}
			if legacy {
				writeLegacySensorMinute(t, o, base)
			}
			for _, second := range []int{17, 44} {
				at = base.Add(time.Duration(second) * time.Second)
				restarted, err := openSensorObservation(a, slog.New(slog.NewTextHandler(io.Discard, nil)))
				if err != nil {
					t.Fatal(err)
				}
				restarted.count([]*contract.SensorRecord{{Identity: contract.EvidenceIdentity{Target: "one"},
					Kind: contract.SensorLogFragment, LogFrag: &contract.LogFragment{Content: []byte("bytes")}}}, map[string]uint64{"one": 1})
				if err := restarted.close(); err != nil {
					t.Fatal(err)
				}
			}
			report := savedSensorMinute(t, o, base)
			log := sensorCountOf(t, report, contract.SensorLogFragment)
			joined := sensorCountOf(t, report, contract.SensorLogRecord)
			if report.Format != observationFormat || report.TimeBasis != observationTimeBasis || report.TimingUnknown != legacy ||
				!report.Partial || report.Sessions != 3 || log.Events != 3 || log.LogBytes != 14 ||
				joined.Events != 3 || joined.LogBytes != 0 {
				t.Fatal("same-minute restart lost counts, timing uncertainty or partial coverage")
			}
			for second := range log.EventsBySecond {
				var wantEvents, wantBytes uint64
				if second == 17 || second == 44 {
					wantEvents, wantBytes = 1, 5
				}
				if !legacy && second == 17 {
					wantEvents++
					wantBytes += 4
				}
				if log.EventsBySecond[second] != wantEvents || log.LogBytesBySecond[second] != wantBytes ||
					joined.EventsBySecond[second] != wantEvents || joined.LogBytesBySecond[second] != 0 {
					t.Fatalf("UTC second %d got wrong restart counts or invented legacy timing", second)
				}
			}
		})
	}
}

func writeLegacySensorMinute(t *testing.T, o *sensorObservation, at time.Time) {
	t.Helper()
	name := fmt.Sprintf("minute-%04d.json", at.Unix()/60%observationSlots)
	path := filepath.Join(o.dir, name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	report["format"] = observationLegacyFormat
	delete(report, "time_basis")
	delete(report, "timing_unknown")
	for _, source := range report["sources"].([]any) {
		for _, count := range source.(map[string]any)["counts"].([]any) {
			delete(count.(map[string]any), "events_by_second")
			delete(count.(map[string]any), "log_bytes_by_second")
		}
	}
	if err := writeSensorObservation(o.dir, name, report); err != nil {
		t.Fatal(err)
	}
}

func TestSensorObservationMaximumCardinalityReportIsReadable(t *testing.T) {
	base := time.Unix(1_800_000_000, 0).UTC()
	planes := []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow, contract.PlaneLog, contract.PlaneInventory}
	cfg := &Config{Format: ConfigFormat, Installation: strings.Repeat("i", 63), NodeName: "synthetic", Activation: ActivationObserving,
		Observation: &ObservationConfig{ReportDir: filepath.Join(t.TempDir(), "reports")}}
	a := &Agent{cfg: cfg, cluster: contract.ClusterIncarnation("synthetic", "9d2643e6-2801-41b6-815c-f53dc14edde8"),
		nodeUID: "2e98199c-4708-415c-bb8f-fd7322eb5a14", clock: func() time.Time { return base }}
	for i := range maxObservationTargets {
		tc := TargetConfig{Target: fmt.Sprintf("%s%02d", strings.Repeat("t", 61), i),
			Producer: "synthetic", Namespaces: []string{"synthetic"}, Planes: planes}
		cfg.Targets = append(cfg.Targets, tc)
		bound := &target{cfg: tc, planes: map[string]bool{}}
		for _, plane := range planes {
			bound.planes[plane] = true
		}
		a.targets = append(a.targets, bound)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	o, err := openSensorObservation(a, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	at := base.Add(time.Minute)
	maximal := o.startMinute(at, false)
	if len(maximal.Sources) != maxObservationTargets*len(planes) {
		t.Fatal("fixture did not exercise maximum supported cardinality")
	}
	// Use wide decimal values while keeping every minute total in uint64.
	const wide = math.MaxUint64 / 60
	for i := range maximal.Sources {
		for j := range maximal.Sources[i].Counts {
			c := &maximal.Sources[i].Counts[j]
			for second := range c.EventsBySecond {
				var logBytes uint64
				if c.Kind == contract.SensorLogFragment {
					logBytes = wide
				}
				c.add(second, wide, logBytes)
			}
		}
	}
	if err := o.writeMinute(maximal); err != nil {
		t.Fatal(err)
	}
	if roundTrip := savedSensorMinute(t, o, at); !reflect.DeepEqual(roundTrip, maximal) {
		t.Fatal("report did not round-trip at supported maximum cardinality and wide counters")
	}
	name := fmt.Sprintf("minute-%04d.json", at.Unix()/60%observationSlots)
	info, err := os.Stat(filepath.Join(o.dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() <= 256<<10 || info.Size() > maxObservationFile {
		t.Fatalf("fixture did not exercise the reader's former limit and new bound: %d bytes", info.Size())
	}
	t.Logf("readable bound: %d targets, %d sources, %d serialized bytes", maxObservationTargets, len(maximal.Sources), info.Size())
}

func testSensorObservation(t *testing.T, at func() time.Time) (*sensorObservation, *Agent) {
	t.Helper()
	cfg := &Config{Activation: ActivationObserving, Installation: "test",
		Observation: &ObservationConfig{ReportDir: filepath.Join(t.TempDir(), "reports")},
		CRI:         &CRIConfig{PodLogRoot: "/synthetic"}, Tetragon: &TetragonConfig{ExportFile: "/synthetic"}, Targets: []TargetConfig{{Target: "one"}}}
	a := &Agent{cfg: cfg, clock: at, cluster: "synthetic", targets: []*target{{cfg: cfg.Targets[0],
		planes: map[string]bool{contract.PlaneLog: true, contract.PlaneProcess: true}}}}
	o, err := openSensorObservation(a, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return o, a
}

func TestSensorObservationQuietMinuteAndCoverageLoss(t *testing.T) {
	base := time.Unix(1_800_000_000, 0)
	var seconds atomic.Int64
	o, _ := testSensorObservation(t, func() time.Time { return base.Add(time.Duration(seconds.Load()) * time.Second) })
	beat := func(second int64) {
		seconds.Store(second)
		o.coverage(contract.PlaneLog, coverageObserved, fileSourceFreshness)
	}
	for s := int64(0); s <= 120; s++ {
		beat(s)
	}
	seconds.Store(121)
	o.coverage(contract.PlaneLog, coverageUnavailable, 0)
	for s := int64(122); s < 180; s++ {
		beat(s)
	}
	// The source can be read, but its partial minute remains
	// indeterminate. An unconfigured target cannot create a new bucket.
	o.count([]*contract.SensorRecord{{Identity: contract.EvidenceIdentity{Target: "one"},
		Kind: contract.SensorLogFragment, LogFrag: &contract.LogFragment{Content: []byte("12345")}},
		{Identity: contract.EvidenceIdentity{Target: "arbitrary"}, Kind: contract.SensorLogFragment}}, nil)
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	find := func(second int64, plane string) (sensorObservationMinute, sensorObservationSource) {
		t.Helper()
		name := filepath.Join(o.dir, fmt.Sprintf("minute-%04d.json", (base.Unix()+second)/60%observationSlots))
		var report sensorObservationMinute
		if err := readSensorObservation(name, &report); err != nil {
			t.Fatal(err)
		}
		for _, source := range report.Sources {
			if source.Plane == plane {
				return report, source
			}
		}
		t.Fatal("source was not bounded to a configured plane")
		return report, sensorObservationSource{}
	}
	quiet, log := find(60, contract.PlaneLog)
	_, kernel := find(60, contract.PlaneProcess)
	if quiet.Partial || log.Coverage != coverageObserved || log.Indeterminate || log.Counts[0].Events != 0 ||
		kernel.Coverage != coverageUnavailable || !kernel.Indeterminate || len(quiet.Sources) != 2 {
		t.Fatal("quiet source and unavailable source shared the same effective coverage")
	}
	_, log = find(120, contract.PlaneLog)
	if log.Coverage != coverageObserved || !log.Indeterminate || log.Counts[0].Events != 1 || log.Counts[0].LogBytes != 5 {
		t.Fatal("recovery erased partial source coverage or its counted traffic")
	}
}

func TestSensorObservationReportPathCannotAliasOutbox(t *testing.T) {
	o, a := testSensorObservation(t, time.Now)
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	a.cfg.StateDir = filepath.Join(dir, "previous")
	outbox := filepath.Join(a.cfg.StateDir, "spool")
	if err := os.MkdirAll(outbox, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(outbox, alias); err != nil {
		t.Fatal(err)
	}
	a.cfg.Observation.ReportDir = filepath.Join(alias, "subdirectory")
	if o, err := openSensorObservation(a, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		o.close()
		t.Fatal("observation opened a report directory inside the previous outbox")
	}
	entries, err := os.ReadDir(outbox)
	if err != nil || len(entries) != 0 {
		t.Fatal("outbox changed on a rejected observation configuration")
	}
	if err := os.WriteFile(filepath.Join(outbox, "spool.db"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	a.cfg.StateDir = ""
	if o, err := openSensorObservation(a, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		o.close()
		t.Fatal("undeclared existing outbox was adopted as an observation directory")
	}
}
