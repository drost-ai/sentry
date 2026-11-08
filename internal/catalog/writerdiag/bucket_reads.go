package writerdiag

import "time"

// BucketRead measures attempted backend calls, including calls in transactions
// that later abort. It is a latency attribution, not committed-state accounting.
// Keys, values and SQL parameters are never retained.
type BucketRead struct {
	Class     string `json:"class"`
	Bucket    string `json:"bucket"`
	Operation string `json:"operation"`
	Calls     uint64 `json:"calls"`
	Keys      uint64 `json:"requested_keys"`
	Nanos     int64  `json:"elapsed_ns"`
	MaxNanos  int64  `json:"max_ns"`
}

// BeginBucketRead uses the existing explicit bucket audit's bounded lifetime
// and immutable allowlist. Capturing its window never redirects an old read
// into a successor. Unknown bucket labels are counted without being emitted.
func BeginBucketRead(class, bucket, operation string, keys int) func() {
	a := ActiveBucketAudit()
	if a == nil {
		return func() {}
	}
	knownOperation := false
	switch operation {
	case "point", "batch", "share", "scan", "native_point", "native_batch", "native_overlay", "native_global", "native_scan", "native_multi_overlay", "native_multi":
		knownOperation = true
	}
	started := time.Now()
	class = auditClass(class)
	return func() {
		elapsed := time.Since(started).Nanoseconds()
		a.mu.Lock()
		defer a.mu.Unlock()
		if !Enabled() || a.stopped != nil || !time.Now().Before(a.deadline) {
			return
		}
		if !a.allowed[bucket] || !knownOperation {
			a.unlistedReads++
			return
		}
		if a.reads == nil {
			a.reads = map[[3]string]BucketRead{}
		}
		key := [3]string{class, bucket, operation}
		value := a.reads[key]
		value.Class, value.Bucket, value.Operation = class, bucket, operation
		value.Calls++
		value.Keys += uint64(max(0, keys))
		value.Nanos += elapsed
		value.MaxNanos = max(value.MaxNanos, elapsed)
		a.reads[key] = value
	}
}
