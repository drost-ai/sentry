package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/sensor/cri"
	"github.com/drost-ai/sentry/internal/sensor/follow"
	"github.com/drost-ai/sentry/internal/sensor/kube"
	"github.com/drost-ai/sentry/internal/sensor/spool"
	"github.com/drost-ai/sentry/internal/version"
)

// criCursor is a container log file's durable position: the follower
// checkpoint, the physical line in progress and the open partial
// sequences, committed with the records they produced.
type criCursor struct {
	Checkpoint follow.Checkpoint `json:"checkpoint"`
	Line       cri.LineState     `json:"line"`
	Chains     cri.Chains        `json:"chains,omitempty"`
}

// criFile is one followed container log file (one container instance).
type criFile struct {
	path, cursor   string
	life           kube.ContainerLife
	self           bool // the agent's own log, followed only for its probe
	f              *follow.Follower
	line           cri.LineState
	chains         cri.Chains
	idleSince      time.Time
	observedChains map[string]map[string]int
}

// criIdleClose is how long a followed file may be missing (its pod gone)
// before the follower is closed.
const criIdleClose = 2 * time.Minute

// criFinishedClose is how long after its container finished a log read to
// its end is kept open (for the runtime's last writes) before its follower
// is released.
const criFinishedClose = 30 * time.Second

const maxObservedCRIFiles = 256

// followCRI follows the container logs of the node's containers in bound
// namespaces: their paths come from the inventory (pod, UID, container
// name and restart count), never from log content. Each file's records,
// derived partial-sequence records and cursor commit together.
func (a *Agent) followCRI(ctx context.Context) {
	files := map[string]*criFile{}
	released := map[string]bool{}
	defer func() {
		for _, cf := range files {
			if cf.f != nil {
				cf.f.Close()
			}
		}
	}()
	root := a.cfg.CRI.PodLogRoot
	for ctx.Err() == nil {
		if info, err := os.Stat(root); err != nil || a.observation != nil && !info.IsDir() {
			if a.observation != nil {
				coverage := coverageUnavailable
				if os.IsNotExist(err) {
					coverage = coverageMissing
				}
				a.observation.coverage(contract.PlaneLog, coverage, fileSourceFreshness)
			} else {
				a.setLogSource(contract.SourceUnavailable, "container log root unreadable: "+err.Error())
			}
			sleepCtx(ctx, time.Second)
			continue
		}
		a.setLogSource(contract.SourceAvailable, "")
		if !a.criPass(ctx, files, released) {
			sleepCtx(ctx, 200*time.Millisecond)
		}
	}
}

// criPass opens followers for new container logs and reads each once; it
// reports whether any line was read. A follower is released when its
// container has finished and its log is drained to the end of the live
// file (found live: the agent kept every completed pod's log open, and its
// memory grew with them until the kernel killed it; and a pass that read
// nothing between rotated generations is not the end: releasing then lost
// the rest silently), or when its file has been gone for criIdleClose. A released log stays released for the agent's lifetime; a
// restarted agent reads it from its cursor once more and releases it.
func (a *Agent) criPass(ctx context.Context, files map[string]*criFile, released map[string]bool) bool {
	coverage := a.discoverCRI(files, released)
	progress := false
	for key, cf := range files {
		n, err := a.readCRI(ctx, cf)
		if err != nil {
			coverage = coverageUnavailable
			// Reopen from the committed cursor on the next pass.
			a.log.Error("container log read failed", "path", cf.path, "error", err.Error())
			if cf.f != nil {
				cf.f.Close()
			}
			delete(files, key)
			continue
		}
		progress = progress || n > 0
		now := a.clock()
		switch {
		case n == 0 && !cf.self && cf.life.FinishedAt != nil && now.Sub(*cf.life.FinishedAt) > criFinishedClose && cf.f.Drained():
			cf.f.Close()
			delete(files, key)
			if a.observation == nil {
				released[key] = true
			}
		case n == 0 && cf.idle(now):
			cf.f.Close()
			delete(files, key)
		}
	}
	if a.observation != nil {
		if !a.inventoryAvailable() {
			coverage = coverageUnavailable
		}
		a.observation.coverage(contract.PlaneLog, coverage, fileSourceFreshness)
	}
	return progress
}

func (a *Agent) setLogSource(state, why string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sourceState[contract.PlaneLog], a.sourceWhy[contract.PlaneLog] = state, why
}

// idle reports whether the file has been missing for criIdleClose.
func (cf *criFile) idle(now time.Time) bool {
	if _, err := os.Stat(cf.path); err == nil {
		cf.idleSince = time.Time{}
		return false
	}
	if cf.idleSince.IsZero() {
		cf.idleSince = now
	}
	return now.Sub(cf.idleSince) > criIdleClose
}

// discoverCRI opens followers for container instances of bound namespaces
// (and the agent's own container, for its probe) whose log file exists and
// was not released, and refreshes the lifetimes of those already open.
func (a *Agent) discoverCRI(files map[string]*criFile, released map[string]bool) string {
	coverage := coverageObserved
	for _, cl := range a.inv.Containers() {
		self := cl.PodUID == a.selfPodUID && a.selfPodUID != ""
		if !self && len(a.targetsFor(cl.Namespace, contract.PlaneLog)) == 0 {
			continue
		}
		path, err := cri.LogPath(a.cfg.CRI.PodLogRoot, cl.Namespace, cl.PodName, cl.PodUID, cl.ContainerName, cl.RestartCount)
		if err != nil {
			coverage = coverageUnavailable
			continue
		}
		cf, open := files[path]
		if a.observation != nil && !open && cl.FinishedAt != nil && a.clock().Sub(*cl.FinishedAt) > criFinishedClose {
			continue
		}
		if a.observation != nil {
			state := fileObservationState(path, nil)
			if state == coverageUnavailable || coverage == coverageObserved && state == coverageMissing {
				coverage = state
			}
		}
		if open {
			cf.life = cl
			continue
		}
		if released[path] {
			continue
		}
		if _, err := os.Stat(path); err != nil {
			continue
		}
		if a.observation != nil && len(files) >= maxObservedCRIFiles {
			coverage = coverageUnavailable
			continue
		}
		cf = &criFile{path: path, cursor: "cri:" + cl.PodUID + "/" + cl.ContainerName + "/" + fmt.Sprint(cl.RestartCount), life: cl, self: self, chains: cri.Chains{}}
		var cp *follow.Checkpoint
		raw, cursorErr := a.readSourceCursor(cf.cursor)
		if cursorErr != nil {
			now := a.clock()
			a.noteGap(contract.PlaneLog, contract.GapSourceUnavailable, now, now, 0, false, "container log checkpoint unavailable: "+cursorErr.Error())
			continue
		}
		if raw != nil {
			var c criCursor
			if json.Unmarshal(raw, &c) == nil {
				cp, cf.line = &c.Checkpoint, c.Line
				if c.Chains != nil {
					cf.chains = c.Chains
				}
			}
		}
		f, err := a.openSource(follow.Options{
			Path: path, Siblings: cri.Siblings, MaxLine: contract.MaxLogChunk,
			Grace: 2 * time.Second, WaitForRotatedWriter: true,
		}, cp)
		if err != nil {
			coverage = coverageUnavailable
			now := a.clock()
			a.noteGap(contract.PlaneLog, contract.GapSourceUnavailable, now, now, 0, false, "container log unreadable: "+err.Error())
			continue
		}
		if a.observation != nil {
			// Starting at the current end avoids replaying historical
			// bytes, while the time before discovery remains unknown.
			a.observation.gap("", contract.PlaneLog)
		}
		cf.f = f
		files[path] = cf
	}
	return coverage
}

// readCRI reads and commits one batch of a file; it returns the lines read.
func (a *Agent) readCRI(ctx context.Context, cf *criFile) (int, error) {
	lines, cp, err := cf.f.Read(256)
	for _, g := range cf.f.Gaps() {
		if !cf.self {
			a.noteGap(contract.PlaneLog, g.Reason, g.At, g.At, 0, false, "container log "+cf.path+": "+g.Detail)
		}
	}
	if err != nil || len(lines) == 0 {
		return 0, err
	}
	observed := a.clock()
	line := cf.line
	var recs []*contract.SensorRecord
	var targets []*target
	for _, l := range lines {
		frag, err := line.Fragment(l)
		if err != nil {
			return 0, err
		}
		if cf.self {
			if bytes.Contains(frag.Content, []byte(ProbeArg+" "+a.probeNonce)) {
				a.mu.Lock()
				if observed.After(a.stats[contract.PlaneLog].probeAt) {
					a.stats[contract.PlaneLog].probeAt = observed
				}
				a.mu.Unlock()
			}
			continue
		}
		frag.File = contract.LogFileRef{Path: l.Path, Device: l.Dev, Inode: l.Inode, Generation: l.Generation, Offset: l.Start, Length: l.End - l.Start}
		for _, t := range a.targetsFor(cf.life.Namespace, contract.PlaneLog) {
			f := frag
			clock := contract.ClockNodeRealtime
			if f.Timestamp == nil {
				clock = contract.ClockUnknown
			}
			r := a.base(t, contract.SensorLogFragment, observed, f.Timestamp, clock)
			r.Source.Collector, r.Source.CollectorVersion, r.Source.Hook = "sentry-cri", version.Version, "cri_log:kubelet"
			r.Source.NativeID = fmt.Sprintf("%s:%d:%d", l.Generation, l.Start, l.Chunk)
			r.Workload = cf.life.Workload(contract.AttributionMetadata)
			r.LogFrag = &f
			recs = append(recs, r)
			targets = append(targets, t)
		}
	}
	// Invalid fragments are dropped before the derivation indexes them.
	valid := recs[:0:0]
	var validTargets []*target
	for i, r := range recs {
		if len(a.keepValid([]*contract.SensorRecord{r})) == 1 {
			valid, validTargets = append(valid, r), append(validTargets, targets[i])
		}
	}
	recs, targets = valid, validTargets
	if a.observation != nil {
		cf.line = line
		a.countObservedCRI(cf, recs)
		return len(lines), nil
	}
	// Derive may run more than once (a full spool is retried): each run
	// starts from the committed chains; the last run's result is the one
	// committed.
	var chains cri.Chains
	derive := func(ids []contract.EvidenceIdentity) ([]*contract.SensorRecord, map[string][]byte, error) {
		chains = cf.chains.Clone()
		var derived []*contract.SensorRecord
		for i, r := range recs {
			lr, err := chains.Add(targets[i].cfg.Target, r.LogFrag, ids[i].EvidenceID())
			if err != nil || lr == nil {
				if err != nil {
					return nil, nil, err
				}
				continue
			}
			last := lr.LastAt
			d := a.base(targets[i], contract.SensorLogRecord, observed, &last, contract.ClockNodeRealtime)
			d.Source.Collector, d.Source.CollectorVersion, d.Source.Hook = "sentry-cri", version.Version, "cri_log:partial_join"
			d.Source.NativeID = "join:" + lr.Fragments[len(lr.Fragments)-1]
			d.Workload = r.Workload
			d.LogRecord = lr
			if !lr.Complete {
				d.Completeness = contract.Completeness{Status: contract.CompletenessIncomplete, Reasons: []string{"partial_sequence_split_at_256_fragments"}}
			}
			derived = append(derived, d)
		}
		raw, err := json.Marshal(criCursor{Checkpoint: cp, Line: line, Chains: chains})
		return derived, map[string][]byte{cf.cursor: raw}, err
	}
	if err := a.commit(ctx, recs, spool.Changes{Derive: derive}); err != nil {
		return 0, err
	}
	cf.line, cf.chains = line, chains
	if n := len(recs); n > 0 {
		a.mu.Lock()
		a.stats[contract.PlaneLog].events += uint64(len(lines))
		a.stats[contract.PlaneLog].lastEvent = observed
		a.mu.Unlock()
	}
	return len(lines), nil
}

// countObservedCRI uses the same derived-record boundaries without
// creating citations or retaining the joined content. Byte totals come
// from the underlying fragments only.
func (a *Agent) countObservedCRI(cf *criFile, records []*contract.SensorRecord) {
	if cf.observedChains == nil {
		cf.observedChains = map[string]map[string]int{}
	}
	derived := map[string]uint64{}
	for _, r := range records {
		f := r.LogFrag
		if f.Malformed {
			continue
		}
		streams := cf.observedChains[r.Identity.Target]
		if streams == nil {
			streams = map[string]int{}
			cf.observedChains[r.Identity.Target] = streams
		}
		count := streams[f.Stream]
		if count == 0 && f.Tag == "F" {
			continue
		}
		count++
		if ends, _ := cri.PartialChainEnd(f, count); ends {
			derived[r.Identity.Target]++
			count = 0
		}
		streams[f.Stream] = count
	}
	a.observation.count(records, derived)
}
