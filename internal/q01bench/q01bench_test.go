// Package q01bench is the bounded local diagnostic workload of KS-19 Q-01
// (the lead's writer profiling decision of 2026-11-01): the frozen
// envelope's mix of sensor and HTTP evidence through the public interfaces
// into a platform on a real PostgreSQL catalog, with its catalog writer
// measured by operation class (internal/catalog/writerdiag), CPU and
// allocation profiles, journal latencies, retention counters and
// PostgreSQL statistics. It is a diagnostic fixture, not a qualification:
// its dataset is small and freshly cached.
package q01bench

import "time"

// Envelope mix (q01d window 2 on aurora, 459,072 sensor records in 10
// minutes): log fragments 71.5%, socket events 9.8%, process exits 9.3%,
// process execs 8.5%, the rest (audit, heartbeats, inventory, gaps, file)
// under 1%; two node producers carried 99%. HTTP: 100 requests/s.
const (
	sensorPerSecond = 765
	httpPerSecond   = 100
	producers       = 2
	batchInterval   = 250 * time.Millisecond
	logContentBytes = 900
	escalateEvery   = 3 * time.Second
)
