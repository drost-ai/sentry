package archive_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/archive/segment"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"io"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

var mixedCostKinds = []string{contract.SensorLogFragment, contract.SensorSocket, contract.SensorProcessExit, contract.SensorProcessExec, contract.SensorFileAccess, contract.SensorHeartbeat}

func mixedCostKind(i int) string {
	x := i % 100
	switch {
	case x < 65:
		return mixedCostKinds[0]
	case x < 75:
		return mixedCostKinds[1]
	case x < 85:
		return mixedCostKinds[2]
	case x < 95:
		return mixedCostKinds[3]
	case x < 99:
		return mixedCostKinds[4]
	default:
		return mixedCostKinds[5]
	}
}
func mixedCostSensor(target string, p int, seq int, now time.Time) *contract.SensorRecord {
	kind := mixedCostKind(seq - 1)
	cluster := contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")
	node := fmt.Sprintf("%08d-4708-415c-bb8f-fd7322eb5a14", p+1)
	r := &contract.SensorRecord{Format: contract.FormatSensorRecord, Kind: kind, Identity: contract.EvidenceIdentity{Installation: inst, Target: target, Producer: fmt.Sprintf("sensor-%d", p), Epoch: "pipelineprobe0001", Sequence: uint64(seq)}, Source: contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "v1.7.1", PolicyRevision: strings.Repeat("a", 64), NativeID: fmt.Sprintf("%s:%d", kind, seq)}, Scope: contract.SensorScope{Cluster: cluster, NodeUID: node, NodeName: fmt.Sprintf("sensor-%d", p), BootID: "c1652f5a-7b36-4f26-8287-e1a0303a2f7e"}, Workload: &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "e05-app-a", PodUID: "28d64e45-61d4-4593-b454-95b142203ce4", PodName: "probe", ContainerID: "containerd://" + strings.Repeat("9", 64), ContainerName: "load"}, Times: contract.SensorTimes{OccurredAt: &now, OccurredClock: contract.ClockNodeRealtime, ObservedAt: now, SealedAt: now}, Completeness: contract.Completeness{Status: contract.CompletenessComplete}}
	proc := contract.ProcessRef{ExecID: fmt.Sprintf("exec-%d-%d", p, seq), PID: 20292, Binary: "/usr/bin/curl"}
	switch kind {
	case contract.SensorProcessExec:
		r.Exec = &contract.ProcessExec{Process: proc, Acquisition: contract.AcquireKernelEvent, Argv: []byte("/usr/bin/curl http://e05-srv:8080/load"), ArgvForm: contract.ArgvJoinedLossy}
	case contract.SensorProcessExit:
		z := int32(0)
		r.Exit = &contract.ProcessExit{Process: proc, Status: &z, OutcomeKnown: true}
	case contract.SensorSocket:
		r.Socket = &contract.SocketEvent{Process: &proc, Semantics: "connect_attempt", Protocol: "tcp", Family: "inet", LocalAddr: "10.244.1.9", LocalPort: 30001, RemoteAddr: "10.96.0.17", RemotePort: 8080, AddressView: "socket_pre_nat", Direction: "outbound", Cookie: strconv.Itoa(seq)}
	case contract.SensorFileAccess:
		r.File = &contract.FileAccess{Process: proc, Operation: "open", Access: "read", Path: "/etc/hostname", PathKind: "process_supplied", Result: "allowed"}
	case contract.SensorLogFragment:
		line := bytes.Repeat([]byte("x"), 4096)
		sum := sha256.Sum256(line)
		r.LogFrag = &contract.LogFragment{File: contract.LogFileRef{Path: "/var/log/pods/probe/log/0.log", Device: 2049, Inode: 7454, Generation: "lg_" + strings.Repeat("ab", 16), Offset: int64(seq) * 4136, Length: 4136}, Stream: "stdout", Tag: "F", Timestamp: &now, Content: line, LastChunk: true, LineSHA256: hex.EncodeToString(sum[:])}
	case contract.SensorHeartbeat:
		r.Workload = nil
		var planes []contract.PlaneStatus
		for _, pl := range []string{contract.PlaneProcess, contract.PlaneFlow, contract.PlaneLog} {
			planes = append(planes, contract.PlaneStatus{Plane: pl, State: contract.SourceAvailable, CounterEpoch: "ctr00001", LossKnown: true, LastEventAt: &now})
		}
		r.Heartbeat = &contract.SensorHeartbeatInfo{IntervalSeconds: 10, Planes: planes, SpoolMaxBytes: 1 << 30}
	}
	return r
}

func mixedCostRegister(t *testing.T, e *env) []store.ProducerBinding {
	t.Helper()
	var bindings []store.ProducerBinding
	for p := 0; p < 2; p++ {
		rec := mixedCostSensor("demo-web", p, 1, e.now())
		b := store.ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: rec.Identity.Target, Producer: rec.Identity.Producer}
		if err := e.st.Update(func(tx *store.Tx) error {
			return tx.PutSensorSource(contract.SensorSource{Format: contract.FormatSensorSource, Target: b.Target, Producer: b.Producer, Cluster: rec.Scope.Cluster, NodeUID: rec.Scope.NodeUID, Kinds: mixedCostKinds, Planes: []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow, contract.PlaneLog}, CreatedAt: e.now()})
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.RegisterEpoch(b, rec.Identity.Epoch); err != nil {
			t.Fatal(err)
		}
		bindings = append(bindings, b)
	}
	return bindings
}

func mixedCostAdmit(t *testing.T, e *env, bindings []store.ProducerBinding, first, perSource int) []string {
	t.Helper()
	var ids []string
	for p, b := range bindings {
		for offset := first; offset < first+perSource; offset += 64 {
			var records []*contract.SensorRecord
			for seq := offset; seq < min(offset+64, first+perSource); seq++ {
				rec := mixedCostSensor(b.Target, p, seq, e.now())
				if err := rec.Validate(); err != nil {
					t.Fatal(rec.Kind, err)
				}
				records = append(records, rec)
				ids = append(ids, rec.Identity.EvidenceID())
			}
			results, err := e.st.CommitSensorRecords(b, records, []store.SensorHook{e.ar.ExtendSensor})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range results {
				if r.Err != nil || r.Receipt.Archive != contract.ArchivePending {
					t.Fatal("mixed sensor admission", r)
				}
			}
		}
	}
	return ids
}

func mixedCostHTTP(t *testing.T, e *env, n int) []string {
	t.Helper()
	var ids []string
	for i := 0; i < n; i++ {
		e.seq++
		at := e.now()
		requestBody := bytes.Repeat([]byte("q"), 4096)
		responseBody := bytes.Repeat([]byte("s"), 4096)
		bodyFor := func(part string) []byte {
			if part == contract.PartRequestBody {
				return requestBody
			}
			return responseBody
		}
		acct := func(part string) contract.BodyAccounting {
			return contract.BodyAccounting{Declared: 4096, Received: 4096, Forwarded: 4096, Retained: 4096, Complete: true, Termination: contract.TermEOF, SHA256: digest(bodyFor(part)), Part: part}
		}
		rec := &contract.ProducerRecord{Format: contract.FormatProducerRecord, Identity: contract.EvidenceIdentity{Installation: inst, Target: e.binding.Target, Producer: e.binding.Producer, Epoch: e.epoch, Sequence: e.seq}, Kind: contract.KindHTTPTransaction, CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred, Digest: strings.Repeat("0", 64)}, ObservedAt: at, CompletedAt: at, SealedAt: at, Completeness: contract.Completeness{Status: contract.CompletenessComplete}, HTTP: &contract.HTTPTransaction{Connection: contract.Connection{PeerIP: "192.0.2.7"}, ClientIdentity: contract.ClientIdentity{Method: "direct", TrustRule: "direct-edge-v1", IP: "192.0.2.7"}, Request: contract.HTTPRequest{Method: "POST", Scheme: "http", RequestURI: fmt.Sprintf("/mixed/%d", i), Headers: map[string][]string{}, Body: acct(contract.PartRequestBody)}, Response: contract.HTTPResponse{Status: 200, Origin: contract.OriginUpstream, Headers: map[string][]string{}, Body: acct(contract.PartResponseBody)}, Decision: contract.PolicyDecision{Disposition: contract.DispositionForwarded, Canonicalization: contract.CanonicalizationVersion}}}
		for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody} {
			body := bodyFor(part)
			rec.Blobs = append(rec.Blobs, contract.BlobRef{Part: part, SHA256: digest(body), Size: 4096})
			if _, err := e.st.StageBlob(e.binding, e.epoch, e.seq, part, digest(body), bytes.NewReader(body)); err != nil {
				t.Fatal(err)
			}
		}
		if err := rec.Validate(); err != nil {
			t.Fatal(err)
		}
		receipt, err := e.st.CommitRecord(e.binding, rec, e.ing.Project)
		if err != nil || receipt.Archive != contract.ArchivePending {
			t.Fatal(receipt, err)
		}
		ids = append(ids, receipt.EvidenceID)
	}
	return ids
}

func mixedCostEnv(t *testing.T, traces *[]archive.SegmentTrace) *env {
	t.Helper()
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Second, SegmentMaxRecords: 256, IndexedWork: true, Trace: func(tr archive.SegmentTrace) { *traces = append(*traces, tr) }})
	if err := e.st.ConfigureEvidenceGroups(store.GroupRetention{JournalSeconds: 600, HistorySeconds: 600, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 1024, MaxProtectedBytes: 128 << 20}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	e.ar.EnableGroupSummariesExperiment()
	e.ar.EnablePlacementHintsExperiment()
	return e
}

type mixedCostResult struct {
	Scope                  string
	Members                int
	ElapsedNS              int64
	GoAllocatedBytes       uint64
	GoAllocations          uint64
	Segments               []archive.SegmentTrace
	Snapshot               writerdiag.Snapshot
	NativeFrames           map[string]any
	MultiGroupEnabled      bool
	ActualGroupsPerSegment map[string]int
	LogicalGroups          int
	SensorKinds            map[string]int
	Producers              map[string]int
	HTTPExchanges          int
	RequestBodyBytes       int
	ResponseBodyBytes      int
	PendingCandidateRows   uint64
}

func mixedCostMeasure(t *testing.T, e *env, traces *[]archive.SegmentTrace, scope string, run func() []string) {
	t.Helper()
	writerdiag.Enable(true)
	writerdiag.Reset()
	defer writerdiag.Enable(false)
	pendingBefore := e.st.GroupKeyRoutingStatistics().PendingWriter.CollectedRows
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	began := time.Now()
	ids := run()
	elapsed := time.Since(began)
	runtime.ReadMemStats(&after)
	snap := writerdiag.Take()
	writerdiag.Enable(false)
	result := mixedCostResult{Scope: scope, Members: len(ids), ElapsedNS: elapsed.Nanoseconds(), GoAllocatedBytes: after.TotalAlloc - before.TotalAlloc, GoAllocations: after.Mallocs - before.Mallocs, Segments: *traces, Snapshot: snap, NativeFrames: e.ar.NativeFramePublicationInfo(), MultiGroupEnabled: e.st.MultiGroupPrefetchEnabled(), ActualGroupsPerSegment: map[string]int{}, SensorKinds: map[string]int{}, Producers: map[string]int{}, PendingCandidateRows: e.st.GroupKeyRoutingStatistics().PendingWriter.CollectedRows - pendingBefore}
	custodies := map[string]*archive.Custody{}
	groupSets := map[string]map[string]bool{}
	allGroups := map[string]bool{}
	unique := map[string]bool{}
	if err := e.st.View(func(tx *store.Tx) error {
		tx.PrefetchRecordFacts(ids)
		archive.PrefetchCustody(tx, ids)
		for _, id := range ids {
			if unique[id] {
				return fmt.Errorf("duplicate fixture identity")
			}
			unique[id] = true
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c == nil || c.State != contract.ArchiveCommitted || c.VersionID == "" || len(c.History) != 2 {
				return fmt.Errorf("mixed record not exactly committed: %s", id)
			}
			custodies[id] = c
			facts, err := tx.RecordFacts(id)
			if err != nil {
				return err
			}
			if !facts.Found {
				return fmt.Errorf("fixture record absent")
			}
			if facts.Group != "" {
				if groupSets[c.SegmentID] == nil {
					groupSets[c.SegmentID] = map[string]bool{}
				}
				groupSets[c.SegmentID][facts.Group] = true
				allGroups[facts.Group] = true
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Exact kind/source populations are determined by the admitted corpus and
	// validated public records; every admitted ID above must be committed once.
	for _, b := range []int{0, 1} {
		result.Producers[fmt.Sprintf("sensor-%d", b)] = 0
	}
	openedSegments := map[string]*segment.Segment{}
	for _, id := range ids {
		obs, found, err := e.st.SensorObservation(id)
		if err != nil {
			t.Fatal(err)
		}
		if found {
			if obs.EvidenceID != id || obs.Identity.EvidenceID() != id || obs.Durability.Archive != contract.ArchiveCommitted {
				t.Fatal("mixed public projection not committed", id)
			}
			result.SensorKinds[obs.Kind]++
			result.Producers[obs.Identity.Producer]++
		} else {
			result.HTTPExchanges++
			c := custodies[id]
			opened := openedSegments[c.SegmentID]
			if opened == nil {
				seg := e.segment(c.SegmentID)
				if seg == nil || seg.State != archive.StateCommitted || seg.VersionID != c.VersionID {
					t.Fatal("HTTP segment not committed")
				}
				ra := objstore.ReaderAt{Ctx: ctx, Store: e.reader, Key: seg.ObjectKey, VersionID: seg.VersionID, Size: seg.Size}
				opened, err = segment.Open(ctx, ra, seg.Size, segment.Expect{SegmentID: seg.ID, Installation: inst, Target: seg.Target, Class: seg.Class}, e.kp.Unwrap)
				if err != nil {
					t.Fatal(err)
				}
				openedSegments[c.SegmentID] = opened
			}
			for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody} {
				entry, found := opened.Find(id, part)
				if !found {
					t.Fatal("archive omitted HTTP body", id, part)
				}
				reader, err := opened.OpenEntry(entry)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := io.ReadAll(reader)
				if err != nil {
					t.Fatal(err)
				}
				want := bytes.Repeat([]byte("q"), 4096)
				if part == contract.PartResponseBody {
					want = bytes.Repeat([]byte("s"), 4096)
				}
				if !bytes.Equal(raw, want) {
					t.Fatal("archived HTTP body changed", id, part)
				}
				if part == contract.PartRequestBody {
					result.RequestBodyBytes += len(raw)
				} else {
					result.ResponseBodyBytes += len(raw)
				}
			}
		}
	}
	for id, groups := range groupSets {
		result.ActualGroupsPerSegment[id] = len(groups)
	}
	result.LogicalGroups = len(allGroups)
	if enabled, _ := result.NativeFrames["enabled"].(bool); enabled {
		// Counter types are the archiver's own typed snapshot, not decoded JSON.
		members, ok := result.NativeFrames["committed_native_members"].(uint64)
		if !ok || members != uint64(len(ids)-result.HTTPExchanges) {
			t.Fatal("complete native frames were not actually committed", result.NativeFrames)
		}
	}
	if len(result.SensorKinds) != 6 || len(result.Producers) != 2 {
		t.Fatal("fixture lacks all six kinds/two sources", result.SensorKinds, result.Producers)
	}
	if scope == "six-kind/two-source + full HTTP exchanges; archive step only" {
		if len(ids) != 1024 || result.HTTPExchanges != 128 || len(*traces) != 4 || result.RequestBodyBytes != 128*4096 || result.ResponseBodyBytes != 128*4096 {
			t.Fatal("mixed packing changed", len(ids), result.HTTPExchanges, len(*traces))
		}
	} else if len(ids) != 256 || result.HTTPExchanges != 0 || len(*traces) != 1 || result.PendingCandidateRows != 640 {
		t.Fatal("young/deferred work changed", len(ids), result.HTTPExchanges, len(*traces), result.PendingCandidateRows)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("whole_archive_step_cost=%s", raw)
}

func TestArchiveSixKindsTwoSourcesAndHTTPWholeStepCost(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	bindings := mixedCostRegister(t, e)
	ids := mixedCostAdmit(t, e, bindings, 1, 448)
	ids = append(ids, mixedCostHTTP(t, e, 128)...)
	e.advance(2 * time.Second)
	mixedCostMeasure(t, e, &traces, "six-kind/two-source + full HTTP exchanges; archive step only", func() []string {
		if err := e.step(e.lease("mixed-complete-cost")); err != nil {
			t.Fatal(err)
		}
		return ids
	})
}

func TestArchiveYoungPartialRepeatedWholeWorkCost(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	bindings := mixedCostRegister(t, e)
	mixedCostMeasure(t, e, &traces, "four young admission/claim wakes; includes all 256 admissions plus 640 candidate visits", func() []string {
		lease := e.lease("mixed-young-cost")
		var ids []string
		for wave := 0; wave < 4; wave++ {
			ids = append(ids, mixedCostAdmit(t, e, bindings, 1+wave*32, 32)...)
			if err := e.step(lease); err != nil {
				t.Fatal(err)
			}
		}
		return ids
	})
}
