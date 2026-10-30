package agent

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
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
	recs := a.gapRecords(now)
	got := map[string][]string{}
	for _, r := range recs {
		got[r.Identity.Target] = append(got[r.Identity.Target], r.Gap.Reason)
	}
	if len(recs) != 3 || len(got["shop"]) != 2 || len(got["blog"]) != 1 || got["blog"][0] != contract.GapKernelDrop {
		t.Fatalf("gap records per target: %v", got)
	}
}
