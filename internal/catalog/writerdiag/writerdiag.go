// Package writerdiag measures the catalog's single writer when enabled
// (KS-19 Q-01 diagnostics): for each fixed operation class, how long work
// waited to reach the writer, waited for its mutex and held it, and how
// that time divides between beginning the transaction, the ownership
// check, the caller's callback, flushing its writes and committing, with
// retries, reads, writes and group statistics.
//
// It is off by default; while off every entry point returns at once and
// nothing is recorded. Labels are fixed strings (classes, phases and
// counters below): no evidence, request, credential, SQL or target text.
package writerdiag

import (
	"context"
	"math"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var enabled atomic.Bool

// Enable turns the diagnostics on or off.
func Enable(on bool) { enabled.Store(on) }

// Enabled reports whether the diagnostics are on.
func Enabled() bool { return enabled.Load() }

// Operation classes.
const (
	ClassHTTPStage         = "http_stage"
	ClassHTTPCommit        = "http_commit"
	ClassSensorCommit      = "sensor_commit"
	ClassDetector          = "detector"
	ClassRetentionSelect   = "retention_select"
	ClassRetentionDispatch = "retention_dispatch"
	ClassRetentionDerived  = "retention_derived"
	ClassRetentionOther    = "retention_other"
	ClassMetadata          = "metadata"
	ClassArchive           = "archive"
	ClassAction            = "action"
	ClassWork              = "work"
	ClassAPI               = "api"
	// ClassGroup is a group commit's own transaction: it carries calls
	// of several classes, each also measured under its own class.
	ClassGroup         = "group"
	ClassOther         = "other"
	ClassGroupPhysical = "group_physical"
)

// Phases (durations).
const (
	// PhaseQueueArrival: from a grouped call's arrival to the group
	// committer taking it.
	PhaseQueueArrival = "queue_arrival"
	// PhaseQueueWriter: from the committer taking a call to its callback
	// starting (the group's mutex wait and the calls before it).
	PhaseQueueWriter = "queue_to_writer"
	// PhaseMutexWait: waiting for the backend's writer mutex.
	PhaseMutexWait = "mutex_wait"
	// PhaseHeld: the writer mutex held, attempts and backoff included.
	PhaseHeld = "held"
	// PhaseBegin, PhaseOwner, PhaseCallback, PhaseFlush and PhaseCommit
	// divide an attempt: beginning the transaction, the ownership and
	// durability check, the callback (its reads included), writing its
	// overlay and committing.
	PhaseBegin    = "begin"
	PhaseOwner    = "owner_check"
	PhaseCallback = "callback"
	PhaseFlush    = "flush"
	PhaseCommit   = "commit"
	// PhaseWritePut, PhaseWriteDelete and PhaseWriteCounter divide a
	// flush's batch write by statement (each within PhaseFlush).
	PhaseWritePut     = "write_put"
	PhaseWriteDelete  = "write_delete"
	PhaseWriteCounter = "write_counter"
	// PhaseBackoff: waiting between a failed attempt and the next.
	PhaseBackoff = "backoff"
	// PhaseRetryGate is admission to a first/shared or retry/exclusive attempt.
	PhaseRetryGate = "retry_gate_wait"
	// PhaseRollback: rolling a failed grouped call back to its savepoint.
	PhaseRollback = "rollback"
	// Metadata operation times are nested inside the callback. They include
	// reads and buffered mutations, but exclude the later overlay flush.
	PhaseMetadataJournal    = "metadata_journal"
	PhaseMetadataOutcomes   = "metadata_outcomes"
	PhaseMetadataPairs      = "metadata_pairs"
	PhaseMetadataTombstones = "metadata_tombstones"
	PhaseMetadataReceipts   = "metadata_receipts"
	// Archive committed phases are final callback-to-commit cost only, not
	// admission or all-attempt occupancy. The nested phases include failed
	// attempts; their totals must not be added to these or to PhaseCallback.
	PhaseArchiveClaimCommitted   = "archive_claim_committed"
	PhaseArchiveClaimFailed      = "archive_claim_failed_final_attempt"
	PhaseArchivePublishCommitted = "archive_publish_committed"
	PhaseArchivePublishFailed    = "archive_publish_failed_final_attempt"
	PhaseArchiveClaimScan        = "archive_claim_scan"
	PhaseArchiveClaimMembers     = "archive_claim_members"
	PhaseArchivePublishPrefetch  = "archive_publish_prefetch"
	PhaseArchivePublishMembers   = "archive_publish_members"
	PhaseArchiveNativePlan       = "archive_native_plan"
)

// PhaseNesting names, for each phase recorded inside another, the phase
// that contains it. Their durations nest: a backend attempt's callback
// includes the store's flush, a flush its batch-write statements, and
// the writer's hold every phase of its attempts; a grouped call's
// callback (under the call's class) lies inside the group class's
// callback. Nested totals must not be added to their container's.
var PhaseNesting = map[string]string{
	PhaseBegin:                   PhaseHeld,
	PhaseOwner:                   PhaseHeld,
	PhaseCallback:                PhaseHeld,
	PhaseCommit:                  PhaseHeld,
	PhaseBackoff:                 PhaseHeld,
	PhaseRetryGate:               PhaseHeld,
	PhaseFlush:                   PhaseCallback,
	PhaseWritePut:                PhaseFlush,
	PhaseWriteDelete:             PhaseFlush,
	PhaseWriteCounter:            PhaseFlush,
	PhaseRollback:                PhaseCallback,
	PhaseMetadataJournal:         PhaseCallback,
	PhaseMetadataOutcomes:        PhaseCallback,
	PhaseMetadataPairs:           PhaseCallback,
	PhaseMetadataTombstones:      PhaseCallback,
	PhaseMetadataReceipts:        PhaseCallback,
	PhaseArchiveClaimCommitted:   PhaseHeld,
	PhaseArchiveClaimFailed:      PhaseHeld,
	PhaseArchivePublishCommitted: PhaseHeld,
	PhaseArchivePublishFailed:    PhaseHeld,
	PhaseArchiveClaimScan:        PhaseCallback,
	PhaseArchiveClaimMembers:     PhaseCallback,
	PhaseArchivePublishPrefetch:  PhaseCallback,
	PhaseArchivePublishMembers:   PhaseCallback,
	PhaseArchiveNativePlan:       PhaseCallback,
}

// Counters.
const (
	CountTransactions      = "transactions"
	CountAttempts          = "attempts"
	CountRetries           = "retries"
	CountFailed            = "failed"
	CountReads             = "backend_reads"
	CountWrites            = "keys_written"
	CountWriteBytes        = "bytes_written"
	CountGroupCalls        = "group_calls"
	CountRollbacks         = "rollbacks"
	CountNativeGroupReads  = "native_group_read_requests"
	CountNativeGroupWrites = "native_group_write_requests"
	CountNativeGroupDrops  = "native_group_physical_drops"
)

type ctxKey struct{}

// WithClass returns ctx carrying class.
func WithClass(ctx context.Context, class string) context.Context {
	return context.WithValue(ctx, ctxKey{}, class)
}

// ClassOf returns the class ctx carries (ClassOther when none).
func ClassOf(ctx context.Context) string {
	if c, ok := ctx.Value(ctxKey{}).(string); ok {
		return c
	}
	return ClassOther
}

// Caller classifies the code that opened a transaction from its call
// stack (skip frames above the caller of Caller), skipping the store,
// the catalog backends, retention's transaction wrapper and the runtime.
// It costs a stack walk; callers use it only while Enabled.
func Caller(skip int) string {
	pcs := make([]uintptr, 24)
	n := runtime.Callers(skip+2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	var chain []string
	for len(chain) < 3 {
		f, more := frames.Next()
		name := f.Function
		if name != "" && !strings.Contains(name, "/internal/store.") && !strings.Contains(name, "/internal/catalog") &&
			!strings.HasPrefix(name, "runtime.") && !strings.HasPrefix(name, "sync.") && !strings.HasPrefix(name, "runtime/") {
			chain = append(chain, name[strings.LastIndex(name, "/")+1:])
		}
		if !more {
			break
		}
	}
	return classify(strings.Join(chain, " "))
}

// classify maps a caller chain (outermost frames last) to a class.
func classify(chain string) string {
	switch {
	case strings.Contains(chain, "ingest.(*SensorService)"):
		return ClassSensorCommit
	case strings.Contains(chain, "ingest.(*Service).stage"), strings.Contains(chain, "ingest.(*Service).upload"), strings.Contains(chain, "ingest.(*Service).Stage"):
		return ClassHTTPStage
	case strings.Contains(chain, "ingest.(*Service)"):
		return ClassHTTPCommit
	case strings.Contains(chain, "detect."):
		return ClassDetector
	case strings.Contains(chain, "retention.(*Service).planPhase"), strings.Contains(chain, "retention.(*Service).revisitDeferred"):
		return ClassRetentionSelect
	case strings.Contains(chain, "retention.(*Service).dispatchRaw"):
		return ClassRetentionDispatch
	case strings.Contains(chain, "retention.(*Service).dispatchDerived"):
		return ClassRetentionDerived
	case strings.Contains(chain, "retention.(*Metadata)"):
		return ClassMetadata
	case strings.Contains(chain, "retention."):
		return ClassRetentionOther
	case strings.Contains(chain, "archive."):
		return ClassArchive
	case strings.Contains(chain, "action."):
		return ClassAction
	case strings.Contains(chain, "work."):
		return ClassWork
	case strings.Contains(chain, "api."):
		return ClassAPI
	}
	return ClassOther
}

// Histogram buckets: exponential from 1 µs by a factor of 2^(1/4) (about
// 19% per bucket) up to about 10 minutes.
const (
	bucketBase   = float64(time.Microsecond)
	bucketFactor = 1.189207115 // 2^(1/4)
	buckets      = 118
)

type hist struct {
	counts [buckets + 1]uint64
	n      uint64
	sum    time.Duration
	max    time.Duration
}

func (h *hist) add(d time.Duration) {
	i := 0
	if d > time.Microsecond {
		i = int(math.Log(float64(d)/bucketBase) / math.Log(bucketFactor))
		i = min(max(i, 0), buckets)
	}
	h.counts[i]++
	h.n++
	h.sum += d
	h.max = max(h.max, d)
}

// quantile returns the upper bound of the bucket holding quantile q.
func (h *hist) quantile(q float64) time.Duration {
	if h.n == 0 {
		return 0
	}
	want := uint64(math.Ceil(q * float64(h.n)))
	var seen uint64
	for i, c := range h.counts {
		seen += c
		if seen >= want {
			return min(time.Duration(bucketBase*math.Pow(bucketFactor, float64(i+1))), h.max)
		}
	}
	return h.max
}

var (
	mu       sync.Mutex
	hists    = map[[2]string]*hist{}
	counters = map[[2]string]uint64{}
	started  = time.Now()
)

// Begin returns an end function for an attempted operation. Call it on every
// exit, including errors. When disabled it neither reads the clock nor records
// a sample. Times include aborted attempts; they are not committed-work counts.
func Begin(class, phase string) func() {
	if !Enabled() {
		return func() {}
	}
	started := time.Now()
	return func() { Record(class, phase, time.Since(started)) }
}

// Record adds one duration of phase under class.
func Record(class, phase string, d time.Duration) {
	if !enabled.Load() {
		return
	}
	mu.Lock()
	h := hists[[2]string{class, phase}]
	if h == nil {
		h = &hist{}
		hists[[2]string{class, phase}] = h
	}
	h.add(d)
	mu.Unlock()
}

// Count adds n to counter under class.
func Count(class, counter string, n uint64) {
	if !enabled.Load() || n == 0 {
		return
	}
	mu.Lock()
	counters[[2]string{class, counter}] += n
	mu.Unlock()
}

// Phase is one class and phase's distribution.
type Phase struct {
	Class string        `json:"class"`
	Phase string        `json:"phase"`
	N     uint64        `json:"n"`
	Sum   time.Duration `json:"sum_ns"`
	P50   time.Duration `json:"p50_ns"`
	P95   time.Duration `json:"p95_ns"`
	P99   time.Duration `json:"p99_ns"`
	Max   time.Duration `json:"max_ns"`
}

// Counter is one class and counter's total.
type Counter struct {
	Class   string `json:"class"`
	Counter string `json:"counter"`
	Value   uint64 `json:"value"`
}

// Snapshot is everything recorded since the last Reset.
type Snapshot struct {
	Since       time.Time       `json:"since"`
	Elapsed     time.Duration   `json:"elapsed_ns"`
	Phases      []Phase         `json:"phases"`
	Counters    []Counter       `json:"counters"`
	BucketAudit *BucketSnapshot `json:"bucket_audit,omitempty"`
}

// Take returns the current snapshot, sorted by class and phase.
func Take() Snapshot {
	mu.Lock()
	defer mu.Unlock()
	s := Snapshot{Since: started, Elapsed: time.Since(started), BucketAudit: takeBuckets()}
	for k, h := range hists {
		s.Phases = append(s.Phases, Phase{Class: k[0], Phase: k[1], N: h.n, Sum: h.sum, P50: h.quantile(0.5), P95: h.quantile(0.95), P99: h.quantile(0.99), Max: h.max})
	}
	for k, v := range counters {
		s.Counters = append(s.Counters, Counter{Class: k[0], Counter: k[1], Value: v})
	}
	sort.Slice(s.Phases, func(i, j int) bool {
		if s.Phases[i].Class != s.Phases[j].Class {
			return s.Phases[i].Class < s.Phases[j].Class
		}
		return s.Phases[i].Phase < s.Phases[j].Phase
	})
	sort.Slice(s.Counters, func(i, j int) bool {
		if s.Counters[i].Class != s.Counters[j].Class {
			return s.Counters[i].Class < s.Counters[j].Class
		}
		return s.Counters[i].Counter < s.Counters[j].Counter
	})
	return s
}

// Reset discards what was recorded.
func Reset() {
	mu.Lock()
	hists, counters, started = map[[2]string]*hist{}, map[[2]string]uint64{}, time.Now()
	resetBuckets()
	mu.Unlock()
}
