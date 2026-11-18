package agent

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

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
