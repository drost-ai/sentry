package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/sensor/spool"
)

// A loss of one target's records (settled spool records of its previous
// producer, records the platform rejected) is stated on that target only;
// a loss of the shared source on every target with the plane.
func TestTargetGapsStayOnTheirTarget(t *testing.T) {
	a := &Agent{cfg: &Config{Installation: "e05-qual"}, log: slog.New(slog.NewTextHandler(testWriter{t}, nil)), clock: time.Now, stats: map[string]*planeStats{}}
	for _, p := range contract.SensorPlanes {
		a.stats[p] = &planeStats{}
	}
	a.nodeUID, a.cluster, a.policyRev = nodeUID, contract.ClusterIncarnation("c", kubeSystem), strings.Repeat("0", 64)
	for _, name := range []string{"shop", "blog"} {
		a.targets = append(a.targets, &target{cfg: TargetConfig{Target: name}, producer: "sn-" + name, planes: map[string]bool{contract.PlaneProcess: true}})
	}
	now := time.Now()
	a.noteTargetGap("shop", contract.PlaneProcess, contract.GapExportLoss, now, now, 2, true, "records sealed under producer sn-old")
	a.noteGap(contract.PlaneProcess, contract.GapKernelDrop, now, now, 1, true, "ring buffer")
	recs, _, _ := a.gapRecords(now)
	got := map[string][]string{}
	for _, r := range recs {
		got[r.Identity.Target] = append(got[r.Identity.Target], r.Gap.Reason)
	}
	if len(recs) != 3 || len(got["shop"]) != 2 || len(got["blog"]) != 1 || got["blog"][0] != contract.GapKernelDrop {
		t.Fatalf("gap records per target: %v", got)
	}
}

// The spool's notices of quarantined records (KSL2-02) are stated as gaps
// on their target; records of a plane the source no longer reports are
// stated on one it does, naming theirs, and unattributed events on every
// target, count unknown. An agent that restarts before sealing the gaps
// states them again; the commit that seals them acknowledges the notices,
// so no later agent states them twice.
func TestSpoolNoticesAreStatedUntilSealed(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "spool.key")
	if _, err := seal.GenerateKeyFile(keyFile, "sensor-spool"); err != nil {
		t.Fatal(err)
	}
	open := func(producers map[string]string) *spool.Spool {
		t.Helper()
		sp, err := spool.Open(spool.Options{Dir: filepath.Join(dir, "spool"), KeyFile: keyFile, Installation: "inst", Producers: producers})
		if err != nil {
			t.Fatal(err)
		}
		return sp
	}
	sp := open(map[string]string{"shop": "sn-shop-old", "blog": "sn-blog"})
	shop := &target{cfg: TargetConfig{Target: "shop"}, producer: "sn-shop-old", planes: map[string]bool{contract.PlaneProcess: true}}
	blog := &target{cfg: TargetConfig{Target: "blog"}, producer: "sn-blog", planes: map[string]bool{contract.PlaneProcess: true}}
	agent := func(sp *spool.Spool, targets ...*target) *Agent {
		a := &Agent{cfg: &Config{Installation: "inst"}, sp: sp, log: slog.New(slog.NewTextHandler(testWriter{t}, nil)), clock: time.Now, stats: map[string]*planeStats{}, targets: targets}
		for _, p := range contract.SensorPlanes {
			a.stats[p] = &planeStats{}
		}
		a.nodeUID, a.cluster, a.policyRev = nodeUID, contract.ClusterIncarnation("c", kubeSystem), strings.Repeat("0", 64)
		return a
	}
	a := agent(sp, shop, blog)
	now := time.Now()
	var recs []*contract.SensorRecord
	for i := 0; i < 3; i++ {
		r := a.base(shop, contract.SensorProcessExec, now, nil, contract.ClockUnknown)
		r.Workload = &contract.WorkloadRef{Attribution: contract.AttributionUnresolved, Reason: "container_unknown"}
		r.Exec = &contract.ProcessExec{Process: contract.ProcessRef{ExecID: fmt.Sprint("e", i), PID: 1}, Acquisition: contract.AcquireKernelEvent, Argv: []byte("x"), ArgvForm: contract.ArgvJoinedLossy}
		recs = append(recs, r)
	}
	if _, err := sp.CommitChanges(recs, spool.Changes{PendingAdd: map[string][]byte{"ev": []byte(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	sp.Close()
	// The shop source now reports only files (another producer).
	shop = &target{cfg: TargetConfig{Target: "shop"}, producer: "sn-shop-new", planes: map[string]bool{contract.PlaneFile: true}}
	producers := map[string]string{"shop": "sn-shop-new", "blog": "sn-blog"}
	stated := func(sp *spool.Spool) ([]*contract.SensorRecord, []string) {
		t.Helper()
		a := agent(sp, shop, blog)
		for _, n := range sp.Notices() {
			a.noteNotice(n, now)
		}
		recs, _, acks := a.gapRecords(now)
		return recs, acks
	}
	sp = open(producers)
	if n := sp.Notices(); len(n) != 1 {
		t.Fatalf("notices %+v", n)
	}
	recs, acks := stated(sp)
	if len(recs) != 1 || len(acks) != 1 || recs[0].Identity.Target != "shop" || recs[0].Gap.Plane != contract.PlaneFile || recs[0].Gap.Count != 3 || !recs[0].Gap.CountKnown || !strings.Contains(recs[0].Gap.Detail, "process plane") {
		t.Fatalf("gaps %d %+v, acks %v", len(recs), recs[0].Gap, acks)
	}
	// Restart before the gap was sealed: stated again.
	sp.Close()
	sp = open(producers)
	if again, acks2 := stated(sp); len(again) != 1 || len(acks2) != 1 || acks2[0] != acks[0] {
		t.Fatalf("after a restart: %d gaps, acks %v", len(again), acks2)
	}
	// One heartbeat seals the gaps, acknowledging their notice.
	c := agent(sp, shop, blog)
	c.sourceState, c.sourceWhy = map[string]string{}, map[string]string{}
	for _, n := range sp.Notices() {
		c.noteNotice(n, now)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.heartbeats(ctx)
	sp.Close()
	sp = open(producers)
	if n := sp.Notices(); len(n) != 0 {
		t.Fatalf("sealed notices replayed: %+v", n)
	}
	if again, _ := stated(sp); len(again) != 0 {
		t.Fatalf("stated twice: %d", len(again))
	}
	p, err := sp.PendingWindow("shop", 10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	sealed := 0
	for _, r := range p {
		var rec contract.SensorRecord
		if err := json.Unmarshal(r.Record, &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Gap != nil && rec.Gap.Count == 3 && rec.Gap.Plane == contract.PlaneFile {
			sealed++
		}
	}
	if sealed != 1 {
		t.Fatalf("gap record sealed %d times", sealed)
	}
	sp.Close()
	// The spool key is replaced: unattributed events are stated on every
	// target, count unknown; the shop's sealed gap record, unread, with its
	// count.
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	if _, err := seal.GenerateKeyFile(keyFile, "sensor-spool"); err != nil {
		t.Fatal(err)
	}
	sp = open(producers)
	defer sp.Close()
	recs, acks = stated(sp)
	got := map[string][]string{}
	for _, r := range recs {
		got[r.Identity.Target] = append(got[r.Identity.Target], fmt.Sprintf("%s %d %v", r.Gap.Plane, r.Gap.Count, r.Gap.CountKnown))
	}
	if len(acks) != 2 || len(got["blog"]) != 1 || got["blog"][0] != "process 0 false" || len(got["shop"]) != 2 {
		t.Fatalf("after the key change: %v, acks %v", got, acks)
	}
	// A gap record that fails the schema is not sealed, so its notice is
	// not acknowledged.
	b := agent(sp, shop, blog)
	b.policyRev = "not-a-revision"
	for _, n := range sp.Notices() {
		b.noteNotice(n, now)
	}
	if recs, _, acks := b.gapRecords(now); len(recs) != 3 || len(acks) != 0 {
		t.Fatalf("invalid gap records acknowledged their notices: %d records, acks %v", len(recs), acks)
	}
}
