package contract

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
)

var sensorT0 = time.Date(2026, 10, 29, 15, 50, 0, 0, time.UTC)

func sensorBase(kind string) SensorRecord {
	occurred := sensorT0
	return SensorRecord{
		Format:       FormatSensorRecord,
		Identity:     EvidenceIdentity{Installation: "inst", Target: "shop", Producer: "sensor-worker-1", Epoch: "0123456789abcdefgh", Sequence: 7},
		Kind:         kind,
		Source:       SensorSourceInfo{Collector: "tetragon", CollectorVersion: "v1.7.1", PolicyRevision: strings.Repeat("a", 64), NativeID: "ZTA1:19267"},
		Scope:        SensorScope{Cluster: ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8"), NodeUID: "2e98199c-4708-415c-bb8f-fd7322eb5a14", NodeName: "e05-conv-worker", BootID: "c1652f5a-7b36-4f26-8287-e1a0303a2f7e"},
		Workload:     &WorkloadRef{Attribution: AttributionMetadata, Namespace: "e05-app-a", PodUID: "28d64e45-61d4-4593-b454-95b142203ce4", PodName: "e05-client", ContainerID: "containerd://" + strings.Repeat("9", 64), ContainerName: "client"},
		Times:        SensorTimes{OccurredAt: &occurred, OccurredClock: ClockNodeRealtime, ObservedAt: sensorT0.Add(3 * time.Millisecond), SealedAt: sensorT0.Add(5 * time.Millisecond)},
		Completeness: Completeness{Status: CompletenessComplete},
	}
}

func execRecord() SensorRecord {
	r := sensorBase(SensorProcessExec)
	uid := uint32(1000)
	r.Exec = &ProcessExec{
		Process:     ProcessRef{ExecID: "ZTA1LWNvbnYtd29ya2VyOjMwMzI6MjAyOTI=", PID: 20292, Binary: "/bin/echo"},
		Parent:      &ProcessRef{ExecID: "ZTA1LWNvbnYtd29ya2VyOjMwMzE6MjAyOTE=", PID: 20291, Binary: "/bin/sh"},
		Acquisition: AcquireKernelEvent, UID: &uid,
		Argv:     []byte("\xff\xfe \"arg with space\" q\"uote"),
		ArgvForm: ArgvJoinedLossy, Flags: []string{"execve", "rootcwd"},
	}
	return r
}

func TestSensorRecordRoundTripKeepsBytes(t *testing.T) {
	r := execRecord()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back SensorRecord
	if err := DecodeBytes(data, &back); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !bytes.Equal(back.Exec.Argv, r.Exec.Argv) {
		t.Fatalf("argv bytes changed: %q", back.Exec.Argv)
	}
	if back.Identity.EvidenceID() != r.Identity.EvidenceID() {
		t.Fatal("evidence ID changed")
	}
}

func TestSensorRecordRejectsMalformedUnions(t *testing.T) {
	cases := map[string]func(*SensorRecord){
		"two sections":            func(r *SensorRecord) { r.Exit = &ProcessExit{Process: ProcessRef{ExecID: "x"}} },
		"section of another kind": func(r *SensorRecord) { r.Kind = SensorProcessExit },
		"no section":              func(r *SensorRecord) { r.Exec = nil },
		"node plane without node": func(r *SensorRecord) { r.Scope.NodeUID = "" },
		"no workload statement":   func(r *SensorRecord) { r.Workload = nil },
		"unresolved with pod": func(r *SensorRecord) {
			r.Workload.Attribution = AttributionUnresolved
			r.Workload.Reason = "no_container"
		},
		"resolved without pod":   func(r *SensorRecord) { r.Workload.PodUID = "" },
		"sealed before observed": func(r *SensorRecord) { r.Times.SealedAt = r.Times.ObservedAt.Add(-time.Millisecond) },
		"occurred clock unknown with time": func(r *SensorRecord) {
			r.Times.OccurredClock = ClockUnknown
		},
		"argv form unavailable with bytes": func(r *SensorRecord) { r.Exec.ArgvForm = ArgvUnavailable },
		"binary bytes that are valid utf8": func(r *SensorRecord) { r.Exec.BinaryBytes = []byte("/bin/echo") },
		"complete with reasons":            func(r *SensorRecord) { r.Completeness.Reasons = []string{"x"} },
	}
	for name, mutate := range cases {
		r := execRecord()
		mutate(&r)
		data, _ := json.Marshal(r)
		var back SensorRecord
		if err := DecodeBytes(data, &back); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSensorAuditRecordIsClusterScoped(t *testing.T) {
	r := sensorBase(SensorAudit)
	r.Workload = nil
	r.Times.OccurredClock = ClockAPIServer
	r.Audit = &AuditEvent{AuditID: "a87b9e04-cd94-40a4-be36-09c553584dfa", Stage: AuditStageComplete, Level: "Metadata", Verb: "create",
		User: AuditUser{Username: "kubernetes-admin"}, Object: AuditObjectRef{Resource: "pods", Subresource: "exec", Namespace: "e05-app-a", Name: "e05-client"},
		ResponseCode: 101, StageAt: sensorT0, Original: []byte(`{"kind":"Event"}`)}
	data, _ := json.Marshal(r)
	var back SensorRecord
	if err := DecodeBytes(data, &back); err == nil {
		t.Fatal("an audit record naming a node was accepted")
	}
	r.Scope.NodeUID, r.Scope.NodeName, r.Scope.BootID = "", "", ""
	data, _ = json.Marshal(r)
	var scoped SensorRecord
	if err := DecodeBytes(data, &scoped); err != nil {
		t.Fatalf("cluster-scoped audit record: %v", err)
	}
}

// A heartbeat's scope follows its planes: node planes name the node; the
// audit plane is cluster-scoped; one heartbeat never mixes them.
func TestSensorHeartbeatScopeFollowsItsPlanes(t *testing.T) {
	hb := func(nodeUID string, planes ...string) error {
		r := sensorBase(SensorHeartbeat)
		r.Workload = nil
		r.Times.OccurredAt, r.Times.OccurredClock = nil, ClockUnknown
		r.Scope.NodeUID = nodeUID
		if nodeUID == "" {
			r.Scope.NodeName, r.Scope.BootID = "", ""
		}
		r.Heartbeat = &SensorHeartbeatInfo{IntervalSeconds: 10}
		for _, p := range planes {
			r.Heartbeat.Planes = append(r.Heartbeat.Planes, PlaneStatus{Plane: p, State: SourceAvailable, CounterEpoch: "epoch0001", LossKnown: true})
		}
		data, _ := json.Marshal(r)
		var back SensorRecord
		return DecodeBytes(data, &back)
	}
	node := sensorBase(SensorHeartbeat).Scope.NodeUID
	for _, c := range []struct {
		node   string
		planes []string
		ok     bool
	}{
		{node, []string{PlaneProcess, PlaneInventory}, true},
		{"", []string{PlaneProcess}, false},
		{"", []string{PlaneAudit}, true},
		{node, []string{PlaneAudit}, false},
		{"", []string{PlaneAudit, PlaneProcess}, false},
	} {
		if err := hb(c.node, c.planes...); (err == nil) != c.ok {
			t.Errorf("heartbeat node=%q planes=%v: %v", c.node, c.planes, err)
		}
	}
}

func TestSensorProjectionDisclosesNoSourceBytes(t *testing.T) {
	secret := "SENTINEL-arg-value-7d1f"
	r := execRecord()
	r.Exec.Argv = []byte("--password=" + secret)
	r.Exec.Cwd = []byte("/home/" + secret)
	obs := ProjectSensor(&r, r.Identity.EvidenceID())
	out, _ := json.Marshal(obs)
	if bytes.Contains(out, []byte(secret)) {
		t.Fatalf("projection disclosed argument bytes: %s", out)
	}
	if obs.Process.ArgvBytes != len(r.Exec.Argv) || !strings.Contains(strings.Join(obs.Uncertainties, ","), UncertainArgvLossy) {
		t.Fatalf("projection lost the argument accounting: %+v", obs.Process)
	}
	// No digest of the arguments either: an unkeyed digest of a guessable
	// secret is as good as the secret (the store adds a keyed fingerprint).
	sum := sha256.Sum256(r.Exec.Argv)
	if bytes.Contains(out, []byte(hex.EncodeToString(sum[:]))) || obs.Process.ArgvFingerprint != "" {
		t.Fatalf("projection carries a digest of the arguments: %+v", obs.Process)
	}
	a := sensorBase(SensorAudit)
	a.Workload = nil
	a.Scope = SensorScope{Cluster: a.Scope.Cluster}
	a.Times.OccurredClock = ClockAPIServer
	a.Audit = &AuditEvent{AuditID: "x", Stage: AuditStageComplete, Level: "RequestResponse", Verb: "create", User: AuditUser{Username: "u"},
		Object: AuditObjectRef{Resource: "configmaps"}, StageAt: sensorT0, RequestURI: "/api/v1?x=" + secret, UserAgent: secret,
		HasRequest: true, Original: []byte(`{"requestObject":{"data":{"k":"` + secret + `"}}}`)}
	ao := ProjectSensor(&a, a.Identity.EvidenceID())
	out, _ = json.Marshal(ao)
	if bytes.Contains(out, []byte(secret)) {
		t.Fatalf("audit projection disclosed a sensitive value: %s", out)
	}
	if !ao.Audit.HasObjects {
		t.Fatal("audit projection hides that objects exist")
	}
}

func TestSensorProjectionStatesClockUncertainty(t *testing.T) {
	r := execRecord()
	ahead := r.Times.ObservedAt.Add(5 * time.Second)
	r.Times.OccurredAt = &ahead
	obs := ProjectSensor(&r, r.Identity.EvidenceID())
	if !strings.Contains(strings.Join(obs.Uncertainties, ","), UncertainClockAhead) {
		t.Fatalf("a source clock ahead of observation was not stated: %v", obs.Uncertainties)
	}
	if !obs.Times.OccurredAt.Equal(ahead) {
		t.Fatal("the source time was rewritten")
	}
}

// An accept's return probe is timed at the call's entry: the record keeps
// that time and states it is a lower bound; the flag needs a source time.
func TestSensorProjectionStatesCallEntryTime(t *testing.T) {
	r := execRecord()
	r.Times.OccurredIsCallEntry = true
	obs := ProjectSensor(&r, r.Identity.EvidenceID())
	if !strings.Contains(strings.Join(obs.Uncertainties, ","), UncertainCallEntryTime) || !obs.Times.OccurredIsCallEntry {
		t.Fatalf("a call-entry time was not stated: %v", obs.Uncertainties)
	}
	r.Times.OccurredAt, r.Times.OccurredClock = nil, ClockUnknown
	if err := r.Times.validate(); err == nil {
		t.Fatal("occurred_is_call_entry accepted without occurred_at")
	}
}

// A file operation whose outcome the hook does not show says so.
func TestSensorProjectionStatesUnknownFileOutcome(t *testing.T) {
	r := sensorBase(SensorFileAccess)
	r.File = &FileAccess{Process: ProcessRef{ExecID: "e1", PID: 7}, Operation: FileOpRename, Path: "/e05-scratch/a", NewPath: "/e05-scratch/ro/x", PathKind: "kernel_resolved", Result: FileResultUnknown}
	obs := ProjectSensor(&r, r.Identity.EvidenceID())
	if !strings.Contains(strings.Join(obs.Uncertainties, ","), UncertainFileOutcome) {
		t.Fatalf("an unobserved outcome was not stated: %v", obs.Uncertainties)
	}
	r.File.Result, r.File.Errno = FileResultRefused, 13
	if obs := ProjectSensor(&r, r.Identity.EvidenceID()); strings.Contains(strings.Join(obs.Uncertainties, ","), UncertainFileOutcome) {
		t.Fatal("an observed outcome was called unobserved")
	}
}

func TestClusterIncarnationChangesWithRecreation(t *testing.T) {
	ca := strings.Repeat("c", 64)
	a := ClusterIncarnation(ca, "9d2643e6-2801-41b6-815c-f53dc14edde8")
	b := ClusterIncarnation(ca, "11111111-2801-41b6-815c-f53dc14edde8")
	if a == b || !ValidClusterID(a) {
		t.Fatalf("incarnations %s %s", a, b)
	}
}

func TestSensorSourceRequestScopes(t *testing.T) {
	cluster := ClusterIncarnation("x", "9d2643e6-2801-41b6-815c-f53dc14edde8")
	ok := SensorSourceRequest{Target: "shop", Producer: "sensor-w1", Cluster: cluster, NodeUID: "2e98199c-4708-415c-bb8f-fd7322eb5a14", Kinds: []string{SensorProcessExec, SensorHeartbeat}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	noNode := ok
	noNode.NodeUID = ""
	if noNode.Validate() == nil {
		t.Fatal("a node-plane source without a node was accepted")
	}
	audit := SensorSourceRequest{Target: "shop", Producer: "audit", Cluster: cluster, NodeUID: "2e98199c-4708-415c-bb8f-fd7322eb5a14", Kinds: []string{SensorAudit}}
	if audit.Validate() == nil {
		t.Fatal("an audit source bound to a node was accepted")
	}
}

func FuzzDecodeSensorRecord(f *testing.F) {
	r := execRecord()
	seed, _ := json.Marshal(r)
	f.Add(seed)
	a := sensorBase(SensorGap)
	a.Gap = &SensorGapInfo{Plane: PlaneProcess, Reason: GapKernelDrop, FirstAt: sensorT0, LastAt: sensorT0, Count: 3, CountKnown: true}
	seed, _ = json.Marshal(a)
	f.Add(seed)
	f.Add([]byte(`{"format":"drost.sentry.sensor-record.v1","kind":"process_exec","process_exec":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var rec SensorRecord
		if DecodeBytes(data, &rec) != nil {
			return
		}
		// Anything accepted must project and re-encode.
		obs := ProjectSensor(&rec, rec.Identity.EvidenceID())
		if obs.Kind != rec.Kind {
			t.Fatal("projection changed the kind")
		}
		out, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		var again SensorRecord
		if err := DecodeBytes(out, &again); err != nil {
			t.Fatalf("an accepted record does not re-decode: %v", err)
		}
	})
}

// The argv fingerprint is keyed and scoped to a target: equal arguments
// match within one target only, and nobody without the key can compute it
// (or check a guessed argument against it).
func TestArgvFingerprintIsKeyedAndScoped(t *testing.T) {
	key, other := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	argv := []byte("--password=hunter2")
	fp := ArgvFingerprint(key, "shop", argv)
	sum := sha256.Sum256(argv)
	switch {
	case !regexp.MustCompile(`^af1_[a-z2-7]{26}$`).MatchString(fp):
		t.Fatalf("format %q", fp)
	case fp != ArgvFingerprint(key, "shop", append([]byte(nil), argv...)):
		t.Fatal("equal arguments differ within a target")
	case fp == ArgvFingerprint(key, "blog", argv):
		t.Fatal("fingerprints are comparable across targets")
	case fp == ArgvFingerprint(other, "shop", argv):
		t.Fatal("the fingerprint does not depend on the key")
	case fp == ArgvFingerprint(key, "shop", []byte("--password=hunter3")):
		t.Fatal("different arguments share a fingerprint")
	case strings.Contains(fp, hex.EncodeToString(sum[:])[:16]):
		t.Fatal("the fingerprint exposes the unkeyed digest")
	}
}
