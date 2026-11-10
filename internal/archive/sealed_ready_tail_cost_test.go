package archive_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func readyTailCPU() (uint64, bool) {
	b, err := os.ReadFile("/sys/fs/cgroup/cpu.stat")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "usage_usec" {
			n, err := strconv.ParseUint(f[1], 10, 64)
			return n * 1000, err == nil
		}
	}
	return 0, false
}

// Ready-frontier cost, NOT fresh arrival latency behind debt. The oldest exact
// 1024 native members and128 HTTP exchanges are identical in every arm; only
// later closed cohorts grow. Complete seed/admission/seal costs are recorded
// separately. The normal Step chooses all work; no claim cursor is forced.
func TestSealedCustodyConstantReadyFrontierWithGrowingTail(t *testing.T) {
	raw := os.Getenv("SENTRY_E10_READY_TAIL")
	if raw == "" {
		t.Skip("explicit ready-frontier/tail cost gate")
	}
	debt, err := strconv.Atoi(raw)
	if err != nil || (debt != 0 && debt != 10000 && debt != 30000) {
		t.Fatal("tail must be0/10000/30000")
	}
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	cfg := *e.st.GroupRetention()
	cfg.MaxRecords = 512
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	nativeReviewEnable(t, e, e.ar.Config().Class)
	if !e.st.UsesSealedCustody() {
		t.Fatal("requested real arm did not select persisted sealed mode")
	}
	writerdiag.Enable(true)
	defer writerdiag.Enable(false)
	writerdiag.Reset()
	setupCPU0, setupCPUAvailable := readyTailCPU()
	var setupMemory0 runtime.MemStats
	runtime.ReadMemStats(&setupMemory0)
	setupStart := time.Now()
	setupWriter := e.st.WriterTime()
	setupReads, setupWrites, setupCommits := e.st.BackendReads(), e.st.BackendWrites(), e.st.Commits()
	sources := mixedCostRegister(t, e)
	frontier := mixedCostAdmit(t, e, sources, 1, 512)
	closeGroups := func() {
		t.Helper()
		for range 4 {
			n := 0
			if err := e.st.Update(func(tx *store.Tx) error { var err error; n, err = tx.SealEvidenceGroups(256); return err }); err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				break
			}
		}
		for range 8 {
			groups, err := e.st.NativeCustodyQueueGroups(ctx, true, 64)
			if err != nil {
				t.Fatal(err)
			}
			if len(groups) == 0 {
				return
			}
			var ids []string
			for _, g := range groups {
				ids = append(ids, g.ID)
			}
			for offset := 0; offset < len(ids); offset += 8 {
				if err := e.st.SealGroupsCustody(ctx, ids[offset:min(offset+8, len(ids))]); err != nil {
					t.Fatal(err)
				}
			}
		}
		t.Fatal("bounded fixture sealing did not settle")
	}
	e.advance(31 * time.Second)
	closeGroups()
	var tail []string
	if debt > 0 {
		tail = mixedCostAdmit(t, e, sources, 513, debt/2)
	}
	http := realCustodyCostHTTPInline(t, e, 128)
	e.advance(31 * time.Second)
	closeGroups()
	var groups, pages int
	var pending uint64
	if err := e.st.View(func(tx *store.Tx) error {
		due, err := work.Due(tx, archive.QueueSegments, e.now(), 1)
		if err != nil {
			return err
		}
		if len(due) != 0 {
			t.Fatal("active segment queue was not empty")
		}
		gs, err := tx.EvidenceGroups("", 256)
		if err != nil {
			return err
		}
		for _, g := range gs {
			if !g.SealedCustody() {
				continue
			}
			h, err := tx.GroupCustodySeal(g.ID)
			if err != nil {
				return err
			}
			n, err := tx.NativeGroupPending(&g)
			if err != nil {
				return err
			}
			if n != g.Count {
				t.Fatal("tail is not real sealed unclaimed custody", g.ID, n, g.Count)
			}
			pending += n
			groups++
			pages += len(h.PageDigests)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pending != uint64(1024+debt) || len(traces) != 0 {
		t.Fatal("wrong ready population", pending, len(traces))
	}
	lease := e.lease("ready-frontier")
	setupSnapshot := writerdiag.Take()
	var setupHeld int64
	for _, p := range setupSnapshot.Phases {
		if p.Phase == writerdiag.PhaseHeld {
			setupHeld += int64(p.Sum)
		}
	}
	setupCPU1, setupCPUAvailable1 := readyTailCPU()
	var setupMemory1 runtime.MemStats
	runtime.ReadMemStats(&setupMemory1)
	if setupMemory1.TotalAlloc < setupMemory0.TotalAlloc {
		t.Fatal("allocation counter decreased")
	}
	setupCPUOK := setupCPUAvailable && setupCPUAvailable1 && setupCPU1 >= setupCPU0
	var setupCPU uint64
	if setupCPUOK {
		setupCPU = setupCPU1 - setupCPU0
	}
	setup := map[string]any{"scope": "after fixture/key/catalog creation; all source registration, frontier/tail/HTTP admission, closure, exact seal and ready census", "wall_ns": time.Since(setupStart).Nanoseconds(), "store_successful_ns": int64(e.st.WriterTime() - setupWriter), "backend_reads": e.st.BackendReads() - setupReads, "backend_writes": e.st.BackendWrites() - setupWrites, "commits": e.st.Commits() - setupCommits, "ready_native_members": pending, "groups": groups, "member_pages": pages, "backend_held_all_classes_ns": setupHeld, "writer": setupSnapshot, "cgroup_cpu_available": setupCPUOK, "cgroup_cpu_ns": setupCPU, "go_allocated_bytes": setupMemory1.TotalAlloc - setupMemory0.TotalAlloc, "allocation_scope": "process Go allocations bracket setup including diagnostic snapshots"}
	writerdiag.Enable(true)
	writerdiag.Reset()
	before := e.st.WriterTime()
	reads, writes, commits := e.st.BackendReads(), e.st.BackendWrites(), e.st.Commits()
	var hotMemory0 runtime.MemStats
	runtime.ReadMemStats(&hotMemory0)
	cpu0, cpuOK := readyTailCPU()
	started := time.Now()
	if err := e.ar.Step(ctx, lease); err != nil {
		t.Fatal(err)
	}
	wall := time.Since(started)
	cpu1, cpuOK2 := readyTailCPU()
	var hotMemory1 runtime.MemStats
	runtime.ReadMemStats(&hotMemory1)
	if hotMemory1.TotalAlloc < hotMemory0.TotalAlloc {
		t.Fatal("allocation counter decreased")
	}
	successful := e.st.WriterTime() - before
	snapshot := writerdiag.Take()
	writerdiag.Enable(false)
	hotReads, hotWrites, hotCommits := e.st.BackendReads()-reads, e.st.BackendWrites()-writes, e.st.Commits()-commits
	frozenTraces := append([]archive.SegmentTrace(nil), traces...)
	var held int64
	for _, p := range snapshot.Phases {
		if p.Phase == writerdiag.PhaseHeld {
			held += int64(p.Sum)
		}
	}
	expected := map[string]bool{}
	for _, id := range append(append([]string(nil), frontier...), http...) {
		expected[id] = true
	}
	seen := map[string]bool{}
	nativeCount, httpCount := 0, 0
	var objectBytes int64
	var packing []string
	for _, tr := range frozenTraces {
		seg := e.segment(tr.SegmentID)
		if seg == nil || seg.State != archive.StateCommitted {
			t.Fatal("hot trace lacks committed segment")
		}
		objectBytes += seg.Bytes
		packed, err := json.Marshal(struct {
			Target  string
			Class   string
			Members []string
		}{seg.Target, seg.Class, seg.Entries})
		if err != nil {
			t.Fatal(err)
		}
		packing = append(packing, string(packed))
		for _, id := range seg.Entries {
			if !expected[id] || seen[id] {
				t.Fatal("normal Step changed or duplicated the oldest exact frontier", id)
			}
			seen[id] = true
			if seg.MemberIndex == 2 {
				nativeCount++
			} else {
				httpCount++
			}
		}
	}
	if nativeCount != 1024 || httpCount != 128 || len(seen) != len(expected) {
		t.Fatal("hot normal Step did not complete the exact fixed work", nativeCount, httpCount, len(seen))
	}
	// Freeze hot identity, packing and work BEFORE untimed drain can add credit.
	hotIDs := make([]string, 0, len(seen))
	for id := range seen {
		hotIDs = append(hotIDs, id)
	}
	sort.Strings(hotIDs)
	sum := sha256.Sum256([]byte(strings.Join(hotIDs, "\n")))
	semantics, frames := realCostCustodySemantics(t, e, hotIDs)
	sort.Strings(packing) // Segment IDs are random; ordered member lists are not.
	packingSum := sha256.Sum256([]byte(strings.Join(packing, "\n")))

	hotCPUOK := cpuOK && cpuOK2 && cpu1 >= cpu0
	var hotCPU uint64
	if hotCPUOK {
		hotCPU = cpu1 - cpu0
	}
	hot := map[string]any{"wall_ns": wall.Nanoseconds(), "backend_held_all_classes_ns": held, "store_successful_ns": int64(successful), "backend_reads": hotReads, "backend_writes": hotWrites, "commits": hotCommits, "cgroup_cpu_available": hotCPUOK, "cgroup_cpu_ns": hotCPU, "native": nativeCount, "http": httpCount, "plaintext_object_bytes": objectBytes, "identity_digest": hex.EncodeToString(sum[:]), "packing_digest": hex.EncodeToString(packingSum[:]), "custody_semantics_digest": semantics, "custody_frames": frames, "traces": frozenTraces, "writer": snapshot}
	hot["go_allocated_bytes"] = hotMemory1.TotalAlloc - hotMemory0.TotalAlloc
	hot["allocation_scope"] = "process Go allocations bracket normal Step including tiny CPU-reader observations; not only writer allocations"
	var pendingQueries, pendingRows, pendingBytes uint64
	for _, c := range snapshot.Counters {
		if c.Class != writerdiag.ClassArchive {
			continue
		}
		switch c.Counter {
		case "pending_namespace_registry_queries":
			pendingQueries += c.Value
		case "pending_namespace_registry_rows":
			pendingRows += c.Value
		case "pending_namespace_registry_text_bytes":
			pendingBytes += c.Value
		}
	}
	hot["pending_namespace_registry_queries"] = pendingQueries
	hot["pending_namespace_registry_rows"] = pendingRows
	hot["pending_namespace_registry_text_bytes"] = pendingBytes
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" && pendingQueries == 0 {
		t.Fatal("actual pending membership discovery did not use scoped SQL")
	}
	all := append(append(append([]string(nil), frontier...), tail...), http...)
	for range (len(all)+1023)/1024 + 8 {
		n := 0
		for _, tr := range traces {
			n += tr.Records
		}
		if n == len(all) {
			break
		}
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	count := 0
	for _, tr := range traces {
		count += tr.Records
	}
	if count != len(all) {
		t.Fatal("untimed drain did not archive every tail member", count, len(all))
	}
	cold := archive.NewCold(e.st, e.reader, e.kp)
	defer cold.Purge()
	// Every envelope is still checked, sharing bounded read snapshots rather
	// than opening a new PostgreSQL transaction for each validation point.
	for offset := 0; offset < len(all); offset += 32 {
		ids := all[offset:min(offset+32, len(all))]
		hotBodies, err := e.st.RecordEnvelopeBatch(ids)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range ids {
			remote, err := cold.Envelope(ctx, id)
			if err != nil || hotBodies[id].Err != nil || !bytes.Equal(remote, hotBodies[id].Bytes) {
				t.Fatal("frontier/tail evidence changed", id, err, hotBodies[id].Err)
			}
		}
	}
	for _, id := range http {
		for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody} {
			r, err := cold.OpenPart(ctx, id, part)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(r)
			r.Close()
			want := byte('q')
			if part == contract.PartResponseBody {
				want = 's'
			}
			if err != nil || !bytes.Equal(body, bytes.Repeat([]byte{want}, 4096)) {
				t.Fatal("HTTP full exchange changed", id, part, err)
			}
		}
	}
	_, _ = realCostCustodySemantics(t, e, all)
	result := map[string]any{"scope": "ready-frontier hot Step with larger ready tail; NOT new-arrival latency, complete lifecycle, sustained or capacity acceptance", "sealed": true, "tail_native": debt, "group_max_records": 512, "segment_max_records": 256, "setup": setup, "hot": hot, "all_members_verified": len(all)}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("ready_frontier_cost=%s", encoded)
}
