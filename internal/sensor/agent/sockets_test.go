package agent

import (
	"bufio"
	"log/slog"
	"os"
	"strings"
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
	a := &Agent{cfg: &Config{Installation: "e05-qual", Tetragon: &TetragonConfig{Version: "v1.7.1"}}, log: slog.New(slog.NewTextHandler(testWriter{t}, nil)), clock: time.Now,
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
		// Every record passes the platform's own decoding (TCP_FIN_WAIT1
		// once failed its state pattern and was rejected after delivery).
		if err := a.schemaCheck(r); err != nil {
			t.Fatalf("%s %s: %v", s.Semantics, s.NewState, err)
		}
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

// A record the platform would always refuse is not sealed: it is a counted
// parser-loss gap of its plane.
func TestSchemaInvalidRecordsBecomeGaps(t *testing.T) {
	a := &Agent{cfg: &Config{Installation: "e05-qual"}, log: slog.New(slog.NewTextHandler(testWriter{t}, nil)), clock: time.Now, stats: map[string]*planeStats{}}
	for _, p := range contract.SensorPlanes {
		a.stats[p] = &planeStats{}
	}
	tg := &target{cfg: TargetConfig{Target: "e05-app"}}
	a.nodeUID, a.cluster, a.policyRev = nodeUID, contract.ClusterIncarnation("c", kubeSystem), strings.Repeat("0", 64)
	now := time.Now()
	good := a.base(tg, contract.SensorSocket, now, &now, contract.ClockNodeRealtime)
	good.Source.Collector, good.Source.NativeID = "tetragon", "n1"
	good.Workload = &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "e05-app-a", PodUID: clientPod}
	good.Socket = &contract.SocketEvent{Semantics: contract.SocketStateChange, Protocol: "tcp", Family: "inet", RemoteAddr: "10.96.55.68", RemotePort: 80,
		AddressView: "socket_pre_nat", Direction: "unknown", OldState: "TCP_ESTABLISHED", NewState: "TCP_FIN_WAIT1"}
	bad := *good
	badSock := *good.Socket
	badSock.NewState = "established"
	bad.Socket = &badSock
	kept := a.keepValid([]*contract.SensorRecord{good, &bad})
	if len(kept) != 1 || kept[0] != good {
		t.Fatalf("kept %d records", len(kept))
	}
	if len(a.gaps) != 1 || a.gaps[0].plane != contract.PlaneFlow || a.gaps[0].reason != contract.GapParserLoss || a.gaps[0].count != 1 || !strings.Contains(a.gaps[0].detail, "new_state") {
		t.Fatalf("gaps %+v", a.gaps)
	}
}
