package writerdiag

import (
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// BucketWrite counts the final overlay after the backend reports a successful commit.
// An uncertain/lost commit reply is not observed here; replay/receipt accounting
// remains separate. These diagnostics are not a physical commit ledger.
// Deletes include requests to delete absent keys; bytes are logical key/value
// lengths, not physical IO, WAL, affected rows or a latency attribution.
type BucketWrite struct {
	Class         string `json:"class"`
	Bucket        string `json:"bucket"`
	Puts          uint64 `json:"puts"`
	Deletes       uint64 `json:"deletes"`
	CounterWrites uint64 `json:"counter_writes"`
	KeyBytes      uint64 `json:"key_bytes"`
	ValueBytes    uint64 `json:"value_bytes"`
}

type BucketSnapshot struct {
	Reads             []BucketRead  `json:"read_attempts,omitempty"`
	UnlistedReads     uint64        `json:"unlisted_read_attempts"`
	Since             time.Time     `json:"since"`
	NotAfter          time.Time     `json:"not_after"`
	StoppedAt         *time.Time    `json:"stopped_at,omitempty"`
	Active            bool          `json:"active"`
	Transactions      uint64        `json:"committed_transactions"`
	UnlistedMutations uint64        `json:"unlisted_mutations"`
	Writes            []BucketWrite `json:"writes"`
}

// BucketAudit is one bounded collection window; its state is not shared with a successor.
type BucketAudit struct {
	reads                  map[[3]string]BucketRead
	unlistedReads          uint64
	closed                 atomic.Bool
	mu                     sync.Mutex
	since, deadline        time.Time
	stopped                *time.Time
	allowed                map[string]bool
	writes                 map[[2]string]BucketWrite
	transactions, unlisted uint64
}

var bucketWindow atomic.Pointer[BucketAudit]

// StartBucketAudit enables a separate, bounded, explicitly allowlisted audit.
// Unknown bucket names are never emitted. No keys, values, targets or IDs are
// retained. Ordinary writer diagnostics must also be enabled. The returned stop
// function closes only this window, even if a later window has replaced it.
func StartBucketAudit(names []string, duration time.Duration) (func(), error) {
	return startBucketAuditBounded(names, duration, 10*time.Minute, 128)
}

// StartQualificationBucketAudit retains the same fixed-cardinality, metadata-
// only counters over a declared longer test phase. No keys or values are kept.
// The ordinary debug API keeps its ten-minute bound.
func StartQualificationBucketAudit(names []string, duration time.Duration) (func(), error) {
	return startBucketAuditBounded(names, duration, 2*time.Hour, 256)
}

func startBucketAuditBounded(names []string, duration, maxDuration time.Duration, maxNamespaces int) (func(), error) {
	if len(names) == 0 || len(names) > maxNamespaces || duration <= 0 || duration > maxDuration {
		return nil, errors.New("bucket audit requires unique namespaces and a duration within its declared bounds")
	}
	allowed := make(map[string]bool, len(names))
	for _, name := range names {
		if len(name) == 0 || len(name) > 64 || allowed[name] {
			return nil, errors.New("invalid or duplicate audit namespace")
		}
		for i, c := range name {
			if !(c >= 'a' && c <= 'z' || i > 0 && (c >= '0' && c <= '9' || c == '_')) {
				return nil, errors.New("invalid audit namespace")
			}
		}
		allowed[name] = true
	}
	now := time.Now()
	a := &BucketAudit{since: now, deadline: now.Add(duration), allowed: allowed, writes: map[[2]string]BucketWrite{}}
	for {
		old := bucketWindow.Load()
		if old != nil {
			old.mu.Lock()
			active := old.stopped == nil && time.Now().Before(old.deadline)
			old.mu.Unlock()
			if active {
				return nil, errors.New("a bucket audit is already active")
			}
		}
		if bucketWindow.CompareAndSwap(old, a) {
			break
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			at := time.Now()
			a.stopped = &at
			a.closed.Store(true)
			a.mu.Unlock()
		})
	}, nil
}

// BucketAuditEnabled avoids traversing transaction overlays unless explicitly
// requested. Expiry is also checked under the audit lock when adding a commit.
func BucketAuditEnabled() bool { return ActiveBucketAudit() != nil }

// TakeBucketAudit returns cumulative fixed-label counters without resetting the
// window, so long qualifications can attribute late intervals without gaps.
func TakeBucketAudit() *BucketSnapshot { return takeBuckets() }

// ActiveBucketAudit captures the window before a caller traverses its overlay.
// Holding this handle never redirects an old commit into a replacement window.
func ActiveBucketAudit() *BucketAudit {
	a := bucketWindow.Load()
	if !Enabled() || a == nil || a.closed.Load() || !time.Now().Before(a.deadline) {
		return nil
	}
	return a
}

func auditClass(class string) string {
	switch class {
	case ClassHTTPStage, ClassHTTPCommit, ClassSensorCommit, ClassDetector,
		ClassRetentionSelect, ClassRetentionDispatch, ClassRetentionDerived,
		ClassRetentionOther, ClassMetadata, ClassArchive, ClassAction, ClassWork,
		ClassAPI, ClassGroup:
		return class
	default:
		return ClassOther
	}
}

// RecordCommittedBuckets is called once, only after a successful catalog
// commit. Aborted attempts, savepoint rollbacks and grouped child counters must
// not call it. Every transaction belongs to its completion-observation window.
func RecordCommittedBuckets(class string, writes []BucketWrite) {
	if a := ActiveBucketAudit(); a != nil {
		a.RecordCommitted(class, writes)
	}
}

// RecordCommitted records into this captured window only. A stop or deadline
// during overlay collection discards the observation instead of moving it.
func (a *BucketAudit) RecordCommitted(class string, writes []BucketWrite) {
	if !Enabled() || a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped != nil || !time.Now().Before(a.deadline) {
		return
	}
	a.transactions++
	class = auditClass(class)
	for _, w := range writes {
		if !a.allowed[w.Bucket] {
			a.unlisted += w.Puts + w.Deletes + w.CounterWrites
			continue
		}
		k := [2]string{class, w.Bucket}
		v := a.writes[k]
		v.Class, v.Bucket = class, w.Bucket
		v.Puts += w.Puts
		v.Deletes += w.Deletes
		v.CounterWrites += w.CounterWrites
		v.KeyBytes += w.KeyBytes
		v.ValueBytes += w.ValueBytes
		a.writes[k] = v
	}
}

func takeBuckets() *BucketSnapshot {
	a := bucketWindow.Load()
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := &BucketSnapshot{Since: a.since, NotAfter: a.deadline, Active: Enabled() && a.stopped == nil && time.Now().Before(a.deadline), Transactions: a.transactions, UnlistedMutations: a.unlisted, Writes: []BucketWrite{}}
	if a.stopped != nil {
		at := *a.stopped
		s.StoppedAt = &at
	}
	s.UnlistedReads = a.unlistedReads
	for _, value := range a.reads {
		s.Reads = append(s.Reads, value)
	}
	sort.Slice(s.Reads, func(i, j int) bool {
		if s.Reads[i].Class != s.Reads[j].Class {
			return s.Reads[i].Class < s.Reads[j].Class
		}
		if s.Reads[i].Bucket != s.Reads[j].Bucket {
			return s.Reads[i].Bucket < s.Reads[j].Bucket
		}
		return s.Reads[i].Operation < s.Reads[j].Operation
	})
	for _, w := range a.writes {
		s.Writes = append(s.Writes, w)
	}
	sort.Slice(s.Writes, func(i, j int) bool {
		if s.Writes[i].Class != s.Writes[j].Class {
			return s.Writes[i].Class < s.Writes[j].Class
		}
		return s.Writes[i].Bucket < s.Writes[j].Bucket
	})
	return s
}

func resetBuckets() {
	a := bucketWindow.Load()
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.writes = map[[2]string]BucketWrite{}
	a.reads = map[[3]string]BucketRead{}
	a.unlistedReads = 0
	a.transactions, a.unlisted = 0, 0
	a.since = time.Now()
	// Reset does not extend the original window or revive a stopped audit.
}
