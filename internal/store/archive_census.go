package store

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"math"
	"sync/atomic"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
)

const (
	archiveSegmentBucket = "archive_segments"
	archiveCensusKey     = "archive_segment_census_v1"
	archiveCensusRows    = 16
	archiveCensusBytes   = 1 << 20
)

// ArchiveSegmentState is the classification of a stored segment for health.
type ArchiveSegmentState uint8

const (
	ArchiveSegmentActive ArchiveSegmentState = iota
	ArchiveSegmentCommitted
	ArchiveSegmentConflict
	ArchiveSegmentInvalid
	archiveSegmentStateCount
)

type ArchiveSegmentCounts struct {
	Active, Committed, Conflicts int
}

// ErrArchiveSegmentCensusUnavailable means the catalog cannot provide
// current segment totals. Warming and invalid rows must not look like zero.
var ErrArchiveSegmentCensusUnavailable = errors.New("archive segment counts unavailable")

type archiveSegmentOwner struct {
	StoreOpen    uint64 `json:"store_open"`
	CatalogOwner int64  `json:"catalog_owner,omitempty"`
}

type archiveSegmentClassifier struct {
	classify    func([]byte) ArchiveSegmentState
	owner       archiveSegmentOwner
	initialized atomic.Bool
}

type archiveSegmentCensus struct {
	Owner   archiveSegmentOwner              `json:"owner"`
	Ready   bool                             `json:"ready"`
	Through *[]byte                          `json:"through,omitempty"`
	Counts  [archiveSegmentStateCount]uint64 `json:"counts"`
}

type archiveCensusRecord struct {
	Census    json.RawMessage `json:"census"`
	Integrity string          `json:"integrity"`
}

// RegisterArchiveSegmentClassifier installs the archive's typed decoder
// before its workers start. An owner without it invalidates the census if
// it writes any segment rows.
func (s *Store) RegisterArchiveSegmentClassifier(classify func([]byte) ArchiveSegmentState) {
	runtime := &archiveSegmentClassifier{classify: classify, owner: archiveSegmentOwner{StoreOpen: s.openGen}}
	// Predecessors increment store_opens too. PostgreSQL additionally
	// increments its durable fence even on a backend-only owner open.
	if b, ok := s.db.(interface{ Generation() int64 }); ok {
		runtime.owner.CatalogOwner = b.Generation()
	}
	s.archiveSegmentClassifier.CompareAndSwap(nil, runtime)
}

func (t *Tx) archiveCensusMAC(body []byte) string {
	return t.s.MAC([]byte(archiveCensusKey), []byte(t.s.CatalogID()), body)
}

func (t *Tx) readArchiveCensus() (census archiveSegmentCensus, valid bool) {
	raw := t.GetRaw(bucketMeta, archiveCensusKey)
	if len(raw) == 0 || len(raw) > 4096 {
		return census, false
	}
	var r archiveCensusRecord
	if json.Unmarshal(raw, &r) != nil || !hmac.Equal([]byte(r.Integrity), []byte(t.archiveCensusMAC(r.Census))) ||
		json.Unmarshal(r.Census, &census) != nil || census.Ready == (census.Through != nil) {
		return census, false
	}
	for _, n := range census.Counts {
		if n > math.MaxInt {
			return census, false
		}
	}
	return census, true
}

func (t *Tx) putArchiveCensus(census archiveSegmentCensus) error {
	body, err := json.Marshal(census)
	if err != nil {
		return err
	}
	return t.Put(bucketMeta, archiveCensusKey, archiveCensusRecord{body, t.archiveCensusMAC(body)})
}

func (t *Tx) invalidateArchiveSegmentCensus() error {
	if t.GetRaw(bucketMeta, archiveCensusKey) == nil {
		return t.err
	}
	return t.Delete(bucketMeta, archiveCensusKey)
}

// trackArchiveSegment runs before the segment overlay changes. Its census
// write shares that overlay, including savepoint rollback and writer retry.
// Once backfill passes a key, all subsequent mutations of it are tracked.
func (t *Tx) trackArchiveSegment(key string, next *entry) error {
	runtime := t.s.archiveSegmentClassifier.Load()
	if runtime == nil {
		return t.invalidateArchiveSegmentCensus()
	}
	census, valid := t.readArchiveCensus()
	if valid && census.Owner != runtime.owner {
		// Startup may have timed out before adopting this checkpoint.
		// Its old totals cannot survive a committed untracked mutation.
		return t.invalidateArchiveSegmentCensus()
	}
	if !valid || (!census.Ready && key > string(*census.Through)) {
		return t.err
	}
	var previousState, nextState = archiveSegmentStateCount, archiveSegmentStateCount
	if previous := t.GetRaw(archiveSegmentBucket, key); previous != nil {
		previousState = runtime.classify(previous)
	}
	if t.err != nil {
		return t.err
	}
	if !next.deleted {
		nextState = runtime.classify(next.value)
	}
	if previousState == nextState {
		return nil
	}
	if previousState < archiveSegmentStateCount {
		if census.Counts[previousState] == 0 {
			// The authoritative segment mutation can proceed. A contradictory
			// count becomes unavailable and is rebuilt from the catalog.
			return t.invalidateArchiveSegmentCensus()
		}
		census.Counts[previousState]--
	}
	if nextState < archiveSegmentStateCount {
		census.Counts[nextState]++
	}
	return t.putArchiveCensus(census)
}

// ArchiveSegmentCounts reads current totals in the caller's snapshot.
func (t *Tx) ArchiveSegmentCounts() (ArchiveSegmentCounts, error) {
	census, ready := t.currentArchiveCensus()
	if !ready || census.Counts[ArchiveSegmentInvalid] != 0 {
		return ArchiveSegmentCounts{}, ErrArchiveSegmentCensusUnavailable
	}
	return ArchiveSegmentCounts{
		Active:    int(census.Counts[ArchiveSegmentActive]),
		Committed: int(census.Counts[ArchiveSegmentCommitted]),
		Conflicts: int(census.Counts[ArchiveSegmentConflict]),
	}, nil
}

func (t *Tx) currentArchiveCensus() (archiveSegmentCensus, bool) {
	runtime := t.s.archiveSegmentClassifier.Load()
	census, valid := t.readArchiveCensus()
	return census, valid && runtime != nil && census.Owner == runtime.owner && census.Ready
}

// AdvanceArchiveSegmentCensus validates the stored checkpoint and, if
// necessary, advances it by one bounded page in the retention writer lane.
// A caller can repeat after cancellation or process restart. The checkpoint
// and mutations below its cursor commit in the same catalog transactions.
func (s *Store) AdvanceArchiveSegmentCensus(ctx context.Context) (ready bool, err error) {
	runtime := s.archiveSegmentClassifier.Load()
	if runtime == nil {
		return false, ErrArchiveSegmentCensusUnavailable
	}
	done, err := s.operation()
	if err != nil {
		return false, err
	}
	defer done()
	defer s.enterTx()()
	if err := s.viewContext(ctx, func(t *Tx) error {
		_, ready = t.currentArchiveCensus()
		return t.err
	}); err != nil || ready {
		return ready, err
	}
	class := ""
	if writerdiag.Enabled() {
		class = writerdiag.Caller(0)
	}
	_, err = s.updateLaneContext(ctx, catalog.LaneRetention, class, func(t *Tx) error {
		census, valid := t.readArchiveCensus()
		// At this owner's first successful advancement only, its immediate
		// predecessor may have left a checkpoint. An intervening owner or
		// Store (including an older binary) makes the history unproven.
		previous := runtime.owner
		previous.StoreOpen--
		if previous.CatalogOwner > 0 {
			previous.CatalogOwner--
		}
		canResume := !runtime.initialized.Load() && previous.StoreOpen > 0 && census.Owner == previous
		if !valid || (census.Owner != runtime.owner && !canResume) {
			census = archiveSegmentCensus{}
		}
		census.Owner = runtime.owner
		if !census.Ready {
			rows, scannedBytes := 0, 0
			options := catalog.ScanOptions{Exclusive: true, PageRows: archiveCensusRows}
			if census.Through != nil {
				options.Start = *census.Through
			}
			if err := t.scan(archiveSegmentBucket, options, func(key string, raw []byte) error {
				census.Counts[runtime.classify(raw)]++
				cursor := []byte(key)
				census.Through = &cursor
				rows++
				scannedBytes += len(raw)
				if rows >= archiveCensusRows || scannedBytes >= archiveCensusBytes {
					return catalog.ErrStop
				}
				return ctx.Err()
			}); err != nil {
				return err
			}
			census.Ready = rows < archiveCensusRows && scannedBytes < archiveCensusBytes
			if census.Ready {
				census.Through = nil
			}
		}
		ready = census.Ready
		return t.putArchiveCensus(census)
	})
	if err != nil {
		return false, err
	}
	runtime.initialized.Store(true)
	return ready, nil
}
