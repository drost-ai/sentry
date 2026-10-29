package agent

import (
	"bufio"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/sensor/follow"
	"github.com/drost-ai/sentry/internal/sensor/kube"
)

// TestStateChangesJoinTheirSocketOwner maps real e05-conv flow events of
// the worker node (a client connection to a Service, and a connection to
// an unrouted address that failed). The kind nodes share one kernel and
// state changes run in softirq and timer context, so Tetragon attributed
// the server pod's socket transitions to the client's nc on this node:
// they are not published, because their socket's owner (the server's
// accept, on another node) was never observed here. The client's own
// transitions are published under the owner seen at connect, including
// the failed attempt's SYN_SENT -> CLOSE.
func TestStateChangesJoinTheirSocketOwner(t *testing.T) {
	a := &Agent{cfg: &Config{Tetragon: &TetragonConfig{Version: "v1.7.1"}}, log: slog.New(slog.NewTextHandler(testWriter{t}, nil)), clock: time.Now,
		inv: kube.NewInventory(), stats: map[string]*planeStats{}, nodeUID: nodeUID, nodeName: "e05-conv-worker", cluster: contract.ClusterIncarnation("c", kubeSystem),
		policyRev: "0000000000000000000000000000000000000000000000000000000000000000"}
	for _, p := range contract.SensorPlanes {
		a.stats[p] = &planeStats{}
	}
	a.targets = []*target{{cfg: TargetConfig{Target: "e05-app"}, ns: map[string]bool{"e05-app-a": true}, planes: map[string]bool{contract.PlaneFlow: true}}}
	a.inv.Apply(kube.PodEvent{Type: "ADDED", Pod: clientPodObject()}, time.Now())

	f, err := os.Open("../tetragon/testdata/kind-flow-worker.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []follow.Line
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	for sc.Scan() {
		lines = append(lines, follow.Line{Data: append([]byte(nil), sc.Bytes()...), Last: true})
	}
	recs, pending := a.mapLines(lines, time.Now())
	if len(pending) != 0 {
		t.Fatalf("flow events waited for metadata: %d", len(pending))
	}
	type key struct{ semantics, newState, remote string }
	got := map[key]int{}
	for _, r := range recs {
		s := r.Socket
		if r.Workload == nil || r.Workload.PodUID != clientPod {
			t.Fatalf("flow record attributed to %+v", r.Workload)
		}
		if s.Semantics == contract.SocketStateChange && (!s.OwnerJoined || s.Process == nil || s.Process.PID == 0) {
			t.Fatalf("state change without its owner: %+v", s)
		}
		if s.LocalPort == 8080 || s.RemotePort == 33043 && s.Semantics == contract.SocketStateChange && s.Family == "inet6" {
			t.Fatalf("the server's socket was published from the client's node: %+v", s)
		}
		got[key{s.Semantics, s.NewState, s.RemoteAddr}]++
	}
	want := map[key]int{
		{contract.SocketConnectAttempt, "", "10.96.55.68"}: 1, {contract.SocketConnectAttempt, "", "10.96.255.254"}: 1,
		{contract.SocketClose, "", "10.96.55.68"}: 1, {contract.SocketClose, "", "10.96.255.254"}: 1,
		{contract.SocketStateChange, "TCP_SYN_SENT", "10.96.55.68"}: 1, {contract.SocketStateChange, "TCP_ESTABLISHED", "10.96.55.68"}: 1,
		{contract.SocketStateChange, "TCP_FIN_WAIT1", "10.96.55.68"}:  1,
		{contract.SocketStateChange, "TCP_SYN_SENT", "10.96.255.254"}: 1, {contract.SocketStateChange, "TCP_CLOSE", "10.96.255.254"}: 1,
	}
	if len(got) != len(want) {
		t.Fatalf("flow records %v", got)
	}
	for k, n := range want {
		if got[k] != n {
			t.Fatalf("flow records %v, missing %+v", got, k)
		}
	}
	if a.unjoinedStates != 2 {
		t.Fatalf("unjoined state changes: %d, want the server socket's 2", a.unjoinedStates)
	}
}
