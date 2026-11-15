package retention

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const (
	metadataState      = "metadata_lifecycle"
	receiptBucket      = "deletion_receipts"
	receiptRangeBucket = "deletion_receipt_ranges"
	outcomeRefs        = "metadata_outcome_references"
	tombstoneDue       = "metadata_tombstone_due"
	// Journal replay has several events per record and cheap independent work.
	// Keep its bounded quota separate from adaptive outcome/receipt cleanup.
	journalMaintenanceBatch = 1024
)

type ReferenceIndexer struct {
	Name, Bucket string
	Index        func(*store.Tx, string) error
}

type MetadataStats struct {
	IdentityScanned   uint64    `json:"identity_sequences_scanned"`
	IdentityRecovered uint64    `json:"identities_recovered"`
	Scanned           uint64    `json:"scanned"`
	CompactedOutcomes uint64    `json:"compacted_outcomes"`
	Receipts          uint64    `json:"receipts_created"`
	Tombstones        uint64    `json:"tombstones_removed"`
	DirectRetired     uint64    `json:"direct_retired_records"`
	ReceiptsExpired   uint64    `json:"receipts_expired"`
	LegacyIdentity    uint64    `json:"legacy_identity_visits"`
	Protected         uint64    `json:"protected_visits"`
	Unsettled         uint64    `json:"unsettled_visits"`
	ArchiveResources  uint64    `json:"archive_resource_visits"`
	LastPass          time.Time `json:"last_pass"`
}

// Metadata maintains provenance after configured lookup horizons. It never
// deletes raw evidence or external objects. All changes in a step, including
// its cursor and counters, commit together.
type Metadata struct {
	st           *store.Store
	cfg          MetadataConfig
	refs         []ReferenceIndexer
	log          *slog.Logger
	mu           sync.Mutex
	batch        int
	scheduling   atomic.Pointer[MetadataScheduling]
	healthMu     sync.RWMutex
	healthStats  MetadataStats
	healthFailed bool
	healthReady  bool
	// BeforeCommit is a local fault hook for atomicity tests.
	BeforeCommit func() error
}

func NewMetadata(st *store.Store, cfg MetadataConfig, refs []ReferenceIndexer, log *slog.Logger) (*Metadata, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	seen := map[string]bool{}
	for _, r := range refs {
		if r.Index == nil || r.Name == "" || r.Bucket == "" {
			return nil, errors.New("invalid metadata reference indexer")
		}
		seen[r.Name] = true
	}
	if cfg.Enabled() && (!seen["actions"] || !seen["assessments"]) {
		return nil, errors.New("metadata compaction requires action and assessment reference indexers")
	}
	return &Metadata{st: st, cfg: cfg, refs: refs, log: log, batch: 256}, nil
}
func (m *Metadata) Config() MetadataConfig { return m.cfg }

// MetadataScheduling is observational data from the last successful pass.
// Elapsed includes admission waiting; Hold is the final transaction attempt's
// callback, backend flush and commit. It is not the queue's waiting time.
type MetadataScheduling struct {
	PreviousBatch     int           `json:"previous_batch"`
	NextBatch         int           `json:"next_batch"`
	Hold              time.Duration `json:"writer_hold_ns"`
	Elapsed           time.Duration `json:"elapsed_ns"`
	ProductiveBacklog bool          `json:"productive_backlog"`
	NextDelay         time.Duration `json:"next_delay_ns"`
}

func (m *Metadata) Scheduling() MetadataScheduling {
	if s := m.scheduling.Load(); s != nil {
		return *s
	}
	return MetadataScheduling{PreviousBatch: 256, NextBatch: 256, NextDelay: metadataIdleDelay}
}

func (m *Metadata) Run(ctx context.Context) {
	if !m.cfg.Enabled() {
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	lastLog := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		_, err := m.Step()
		if err != nil && time.Since(lastLog) >= time.Minute {
			m.log.Warn("metadata maintenance deferred", "error", err.Error())
			lastLog = time.Now()
		}
		delay := metadataIdleDelay
		if err == nil {
			delay = m.Scheduling().NextDelay
		}
		timer.Reset(delay)
	}
}

const metadataIdleDelay = 100 * time.Millisecond

// A fixed 100 ms pause caps small batches below the arrival rate even when the
// writer has spare time. Productive queued work instead pays a pause of twice
// its final attempt's writer hold, at least 10 ms. This is a pacing objective,
// not a hard utilization/deadline guarantee: retries, I/O and other work vary.
// Empty/protected scans keep the idle delay, and slow passes yield longer.
func metadataDelay(hold time.Duration, productive bool) time.Duration {
	delay := metadataIdleDelay
	if productive {
		delay = 10 * time.Millisecond
	}
	const maxDuration = time.Duration(1<<63 - 1)
	if hold > maxDuration/2 {
		return maxDuration
	}
	return max(delay, 2*hold)
}

// Step uses one bounded transaction. Index migration completes before any
// provenance is removed; new writes maintain the indexes concurrently.
func (m *Metadata) Step() (MetadataStats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.cfg.Enabled() {
		return m.Stats()
	}
	var out MetadataStats
	readyState := false
	productiveBacklog := false
	started := time.Now()
	cost, err := m.st.UpdateCostLane(catalog.LaneRetention, func(tx *store.Tx) error {
		out = MetadataStats{}
		productiveBacklog = false // aborted attempts never select the next schedule
		if _, err := tx.Get(metadataState, "stats", &out); err != nil {
			return err
		}
		out.DirectRetired = 0
		if _, err := tx.Get(metadataState, directRetiredKey, &out.DirectRetired); err != nil {
			return err
		}
		before := out
		outcomeProgress, pairProgress, tombstoneProgress, receiptProgress := false, false, false, false
		rangeBudget := 2 * m.batch // fresh on every transaction attempt
		endJournal := writerdiag.Begin(writerdiag.ClassMetadata, writerdiag.PhaseMetadataJournal)
		journalErr := tx.MaintainJournal(journalMaintenanceBatch)
		endJournal()
		if journalErr != nil {
			return journalErr
		}
		ready := true
		if m.cfg.CompactionEnabled() {
			var err error
			ready, err = m.indexReferences(tx)
			if err != nil {
				return err
			}
			if ready {
				ready, err = m.indexLegacyOutcomes(tx)
				if err != nil {
					return err
				}
			}
			if ready {
				scanned, recovered, err := tx.BackfillMetadataIdentities(m.batch)
				if err != nil {
					return err
				}
				out.IdentityScanned += scanned
				out.IdentityRecovered += recovered
				if m.cfg.Outcomes.LookupSeconds > 0 {
					// Share one outcome budget, alternating the first queue so a
					// steady stream of either representation cannot starve the other.
					var turn bool
					if _, err := tx.Get(metadataState, "paired_turn", &turn); err != nil {
						return err
					}
					remaining := m.batch
					for _, paired := range []bool{turn, !turn} {
						prior, scanned, resources := out.CompactedOutcomes, out.Scanned, out.ArchiveResources
						var err error
						if paired {
							err = m.compactCatalogPairs(tx, &out, remaining, &rangeBudget)
						} else {
							err = m.compactOutcomes(tx, &out, remaining, &rangeBudget)
						}
						if err != nil {
							return err
						}
						if paired {
							pairProgress = out.CompactedOutcomes > prior
						} else {
							outcomeProgress = out.CompactedOutcomes > prior
						}
						// Resource outcomes have their own bounded scan but this
						// worker cannot retire them. They must not spend the shared
						// record-outcome budget and crowd out the other queue.
						remaining -= int((out.Scanned - scanned) - (out.ArchiveResources - resources))
					}
					if err := tx.Put(metadataState, "paired_turn", !turn); err != nil {
						return err
					}
				}
				cohortProgress, err := m.compactLifecycle(tx, &out, &rangeBudget)
				if err != nil {
					return err
				}
				productiveBacklog = productiveBacklog || cohortProgress
				if m.cfg.Tombstones.LookupSeconds > 0 {
					prior := out.Tombstones
					if err := m.compactTombstones(tx, &out); err != nil {
						return err
					}
					tombstoneProgress = out.Tombstones > prior
				}
				if m.cfg.Outcomes.ReceiptRetainSeconds > 0 {
					prior := out.ReceiptsExpired
					if err := m.expireReceipts(tx, &out); err != nil {
						return err
					}
					receiptProgress = out.ReceiptsExpired > prior
				}

			}
		}
		// A continuation cursor means this bounded pass found more due work.
		// Accelerate only a queue that actually made committed progress, not
		// repeated scans of protected/unsettled records or failed attempts.
		for _, q := range []struct {
			key      string
			progress bool
		}{
			{"outcome_scan", outcomeProgress},
			{"pair_scan", pairProgress},
			{"tombstone_scan", tombstoneProgress},
			{"receipt_scan", receiptProgress},
		} {
			if !q.progress {
				continue
			}
			var scan scanState
			if _, err := tx.Get(metadataState, q.key, &scan); err != nil {
				return err
			}
			productiveBacklog = productiveBacklog || scan.After != ""
		}
		if out.DirectRetired != before.DirectRetired {
			if err := tx.Put(metadataState, directRetiredKey, out.DirectRetired); err != nil {
				return err
			}
		}
		readyState = ready
		out.LastPass = m.st.Now()
		if err := tx.Put(metadataState, "stats", out); err != nil {
			return err
		}
		if m.BeforeCommit != nil {
			return m.BeforeCommit()
		}
		return nil
	})
	m.healthMu.Lock()
	m.healthFailed = err != nil
	if err == nil {
		m.healthStats = out
		m.healthReady = readyState
	}
	m.healthMu.Unlock()
	if err != nil {
		return MetadataStats{}, err
	}
	// Shrink for actual writer occupancy, not time spent waiting for other
	// work. Queueing otherwise drives cheap maintenance down to tiny batches
	// precisely when ingestion needs it to keep pace. Hold includes flush and
	// commit, so slow database work still reduces the next batch.
	previous := m.batch
	if cost.Hold > 50*time.Millisecond {
		m.batch = max(8, m.batch/2)
	} else if cost.Hold < 20*time.Millisecond {
		m.batch = min(256, m.batch+16)
	}
	m.scheduling.Store(&MetadataScheduling{PreviousBatch: previous, NextBatch: m.batch, Hold: cost.Hold, Elapsed: time.Since(started), ProductiveBacklog: productiveBacklog, NextDelay: metadataDelay(cost.Hold, productiveBacklog)})
	return out, nil
}
func (m *Metadata) Stats() (out MetadataStats, err error) {
	err = m.st.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		out = MetadataStats{}
		if _, err := tx.Get(metadataState, "stats", &out); err != nil {
			return err
		}
		out.DirectRetired = 0
		_, err := tx.Get(metadataState, directRetiredKey, &out.DirectRetired)
		return err
	})
	return
}

func (m *Metadata) indexReferences(tx *store.Tx) (bool, error) {
	for _, r := range m.refs {
		prefix := "references/" + r.Name
		if tx.GetRaw(metadataState, prefix+"/done") != nil {
			continue
		}
		after := string(tx.GetRaw(metadataState, prefix+"/cursor"))
		ids := []string{}
		if err := tx.ForEach(r.Bucket, "", after, func(k string, _ []byte) error {
			ids = append(ids, k)
			if len(ids) == m.batch {
				return store.ErrStop
			}
			return nil
		}); err != nil {
			return false, err
		}
		for _, id := range ids {
			if err := r.Index(tx, id); err != nil {
				return false, err
			}
		}
		if len(ids) < m.batch {
			if err := tx.PutRaw(metadataState, prefix+"/done", []byte("1")); err != nil {
				return false, err
			}
		} else if err := tx.PutRaw(metadataState, prefix+"/cursor", []byte(ids[len(ids)-1])); err != nil {
			return false, err
		}
		return false, nil
	}
	return true, nil
}

func finished(state string) bool {
	return state == contract.IntentDone || state == contract.IntentCancelled
}

func (m *Metadata) indexLegacyOutcomes(tx *store.Tx) (bool, error) {
	if tx.GetRaw(metadataState, "legacy_outcomes_done") != nil {
		return true, nil
	}
	after := string(tx.GetRaw(metadataState, "legacy_outcomes_cursor"))
	type row struct {
		key string
		in  Intent
	}
	rows := []row{}
	if err := tx.ForEach(bucketIntents, "dl_", after, func(k string, raw []byte) error {
		var in Intent
		if err := json.Unmarshal(raw, &in); err != nil {
			return err
		}
		if in.ID != k || !contract.ValidID("dl", k) || in.UpdatedAt.IsZero() {
			return fmt.Errorf("invalid deletion intent %s", k)
		}
		rows = append(rows, row{k, in})
		if len(rows) == m.batch {
			return store.ErrStop
		}
		return nil
	}); err != nil {
		return false, err
	}
	for _, r := range rows {
		if !finished(r.in.State) {
			continue
		}
		key := completedKey(&r.in)
		if tx.GetRaw(bucketIntents, key) != nil {
			return false, fmt.Errorf("completed intent destination already exists: %s", r.in.ID)
		}
		if err := tx.Put(bucketIntents, key, r.in); err != nil {
			return false, err
		}
		if err := scheduleResourceHistory(tx, &r.in); err != nil {
			return false, err
		}
		alias := r.in.Kind + "\x00" + r.in.Subject
		if string(tx.GetRaw(bucketIntentOf, alias)) == r.key {
			if err := tx.PutRaw(bucketIntentOf, alias, []byte(key)); err != nil {
				return false, err
			}
		}
		if err := changeOutcomeRefs(tx, &r.in, 1); err != nil {
			return false, err
		}
		if err := tx.Delete(bucketIntents, r.key); err != nil {
			return false, err
		}
	}
	if len(rows) < m.batch {
		return false, tx.PutRaw(metadataState, "legacy_outcomes_done", []byte("1"))
	}
	return false, tx.PutRaw(metadataState, "legacy_outcomes_cursor", []byte(rows[len(rows)-1].key))
}

func changeOutcomeRefs(tx *store.Tx, in *Intent, delta int) error {
	if in.Kind != KindRaw && in.Kind != KindDerived {
		return nil
	}
	var n int
	if _, err := tx.Get(outcomeRefs, in.Subject, &n); err != nil {
		return err
	}
	if n+delta < 0 {
		return errors.New("negative metadata outcome references")
	}
	if n+delta == 0 {
		return tx.Delete(outcomeRefs, in.Subject)
	}
	return tx.Put(outcomeRefs, in.Subject, n+delta)
}

type outcomeMember struct {
	cohort bool
	paired bool
	key    string
	in     Intent
	record store.MetadataRecord
}

type scanState struct {
	After string    `json:"after"`
	Cut   time.Time `json:"cut"`
}

// clampCut keeps a resumed pass no more aggressive than the current settings.
// A larger history horizon (or a backward clock step) moves the safe cutoff
// earlier. Previously completed work stays completed; pending rows retain the
// newly promised history. Shortening a horizon does not expand a pass mid-scan.
func (s *scanState) clampCut(current time.Time) {
	if s.Cut.IsZero() || s.Cut.After(current) {
		s.Cut = current
	}
}

func (m *Metadata) compactOutcomes(tx *store.Tx, stats *MetadataStats, budget int, rangeBudget *int) error {
	defer writerdiag.Begin(writerdiag.ClassMetadata, writerdiag.PhaseMetadataOutcomes)()
	if budget <= 0 {
		return nil
	}
	var scan scanState
	if _, err := tx.Get(metadataState, "outcome_scan", &scan); err != nil {
		return err
	}
	scan.clampCut(m.st.Now().Add(-seconds(m.cfg.Outcomes.LookupSeconds)))
	var rows []outcomeMember
	more := false
	if err := tx.ForEach(bucketIntents, completedPrefix, scan.After, func(k string, raw []byte) error {
		var in Intent
		if err := json.Unmarshal(raw, &in); err != nil {
			return err
		}
		if !finished(in.State) || !contract.ValidID("dl", in.ID) || completedKey(&in) != k || in.Policy < 1 || !contract.ValidName(in.Target) {
			return fmt.Errorf("invalid completed intent %s", in.ID)
		}
		if in.UpdatedAt.After(scan.Cut) {
			return store.ErrStop
		}
		if len(rows) == budget {
			more = true
			return store.ErrStop
		}
		rows = append(rows, outcomeMember{key: k, in: in})
		return nil
	}); err != nil {
		return err
	}
	ids := make([]string, 0, len(rows))
	aliases := make([]string, 0, len(rows))
	for _, r := range rows {
		if r.in.Kind == KindRaw || r.in.Kind == KindDerived {
			ids = append(ids, r.in.Subject)
			aliases = append(aliases, r.in.Kind+"\x00"+r.in.Subject)
		}
	}
	tx.Prefetch(bucketIntentOf, aliases)
	tx.Prefetch("records", ids)
	tx.PrefetchMetadataReferences(ids)
	tx.Prefetch(bucketMarks, ids)
	tx.Prefetch(outcomeRefs, ids)
	archive.PrefetchCustody(tx, ids)
	held, err := evidenceSet(tx, bucketHeld)
	if err != nil {
		return err
	}
	claimed, err := evidenceSet(tx, bucketClaims)
	if err != nil {
		return err
	}
	protections := &protections{held: held, claimed: claimed}
	if m.terminalRetirementEnabled() {
		prefetchIntents(tx, KindRaw, ids)
		prefetchIntents(tx, KindDerived, ids)
		tx.Prefetch("record_envelopes", ids)
		var due []string
		for _, id := range ids {
			rec, err := tx.MetadataRecord(id)
			if err != nil {
				return err
			}
			if rec.DerivedExpiredAt != nil {
				due = append(due, store.TimeKey(*rec.DerivedExpiredAt)+"\x00"+id)
			}
		}
		tx.Prefetch(tombstoneDue, due)
	}
	groups := map[string][]outcomeMember{}
	retired := map[string]map[string]bool{}
	seen := map[string]bool{}
	remaining, last := budget, scan.After
	for _, r := range rows {
		if keys := retired[r.in.Subject]; keys != nil {
			if !keys[r.key] {
				return errors.New("additional outcome for directly retired record")
			}
			last = r.key
			continue
		}
		// Do not split an otherwise eligible terminal pair merely because
		// an archive/protected row consumed the odd final budget unit.
		// Leave this row before the cursor for the next bounded pass.
		pairCandidate := m.terminalRetirementEnabled() && !seen[r.in.Subject] && r.in.State == contract.IntentDone && (r.in.Kind == KindRaw || r.in.Kind == KindDerived)
		if remaining == 0 || (remaining == 1 && pairCandidate) {
			more = true
			break
		}
		remaining--
		last = r.key
		stats.Scanned++
		if r.in.Kind != KindRaw && r.in.Kind != KindDerived {
			stats.ArchiveResources++
			continue
		}
		rec, err := tx.MetadataRecord(r.in.Subject)
		if err != nil {
			return err
		}
		if !rec.Found {
			return fmt.Errorf("completed outcome %s has no record", r.in.ID)
		}
		if rec.Target != r.in.Target {
			return fmt.Errorf("completed outcome %s names another target", r.in.ID)
		}
		if rec.Identity == (contract.EvidenceIdentity{}) {
			stats.LegacyIdentity++
			continue
		}
		if r.in.State == contract.IntentDone && ((r.in.Kind == KindRaw && rec.RawExpiredAt == nil) || (r.in.Kind == KindDerived && rec.DerivedExpiredAt == nil)) {
			return fmt.Errorf("completed outcome %s has no matching expiry", r.in.ID)
		}
		protected, err := metadataProtected(tx, protections, rec.EvidenceID)
		if err != nil {
			return err
		}
		if protected {
			stats.Protected++
			continue
		}
		floor, err := tx.ReplayFloor(rec.Identity)
		if err != nil {
			return err
		}
		if floor < rec.Identity.Sequence {
			stats.Unsettled++
			continue
		}
		r.record = rec
		if !seen[r.in.Subject] && remaining > 0 {
			keys, err := m.retireTerminal(tx, r, stats)
			if err != nil {
				return err
			}
			if len(keys) > 0 {
				remaining--
				retired[r.in.Subject] = map[string]bool{keys[0]: true, keys[1]: true}
				continue
			}
		}
		seen[r.in.Subject] = true
		group := fmt.Sprintf("%s\x00%s\x00%s\x00%08d\x00%s\x00%s", rec.Target, rec.Identity.Producer, rec.Identity.Epoch, r.in.Policy, r.in.Kind, r.in.State)
		groups[group] = append(groups[group], r)
	}
	names := make([]string, 0, len(groups))
	for k := range groups {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := m.writeReceipts(tx, groups[name], stats, rangeBudget); err != nil {
			return err
		}
	}
	if more {
		scan.After = last
	} else {
		scan = scanState{}
	}
	return tx.Put(metadataState, "outcome_scan", scan)
}

func metadataProtected(tx *store.Tx, p *protections, id string) (bool, error) {
	if protected, err := tx.GroupNeedsMetadata(id); err != nil || protected {
		return protected, err
	}
	if pending, err := tx.PendingConsumer(id); err != nil || pending {
		return pending, err
	}
	if tx.GetRaw(bucketMarks, id) != nil {
		return true, nil
	}
	for _, b := range []string{bucketHeld, bucketClaims} {
		yes, err := p.has(tx, b, id)
		if err != nil || yes {
			return yes, err
		}
	}
	if yes, err := tx.MetadataReferenced(id); err != nil || yes {
		return yes, err
	}
	c, err := archive.GetCustody(tx, id)
	if err != nil {
		return false, err
	}
	if c != nil && (c.State == contract.ArchiveOverdue || c.State == contract.ArchiveLost || c.State == contract.ArchivePending) {
		return true, nil
	}
	return false, nil
}

func receiptPrefix(r contract.DeletionReceipt) string {
	return strings.Join([]string{r.Target, r.Producer, r.Epoch, r.Phase, r.Outcome}, "\x00") + "\x00"
}
func receiptDigest(r contract.DeletionReceipt) string {
	r.ReceiptID = ""
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	return "dr1_" + hex.EncodeToString(sum[:])
}

type receiptRange struct {
	To      uint64 `json:"to_sequence"`
	Receipt string `json:"receipt_id"`
}

func (m *Metadata) writeReceipts(tx *store.Tx, rows []outcomeMember, stats *MetadataStats, rangeBudget *int) error {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].record.Identity.Sequence == rows[j].record.Identity.Sequence {
			return rows[i].in.ID < rows[j].in.ID
		}
		return rows[i].record.Identity.Sequence < rows[j].record.Identity.Sequence
	})
	for len(rows) > 0 {
		first := rows[0]
		r := contract.DeletionReceipt{Format: contract.FormatDeletionReceipt, Installation: m.st.Installation(), Target: first.record.Target, Producer: first.record.Identity.Producer, Epoch: first.record.Identity.Epoch, PolicyRevision: first.in.Policy, Phase: first.in.Kind, Outcome: first.in.State, FirstOutcomeAt: first.in.UpdatedAt, LastOutcomeAt: first.in.UpdatedAt, RestoreIncarnation: m.st.Incarnation()}
		n := 0
		for n < len(rows) && n < maxReceiptMembers {
			row := rows[n]
			seq := row.record.Identity.Sequence
			if len(r.Runs) > 0 {
				last := &r.Runs[len(r.Runs)-1]
				if seq <= last.To {
					break
				} // distinct attempts never collapse into one outcome
				if seq-last.To == 1 {
					last.To = seq
				} else {
					if len(r.Runs) == maxReceiptRuns {
						break
					}
					r.Runs = append(r.Runs, contract.SequenceRun{From: seq, To: seq})
				}
			} else {
				r.Runs = append(r.Runs, contract.SequenceRun{From: seq, To: seq})
			}
			r.Members++
			if row.in.CatalogOnly {
				r.CatalogOnly++
			}
			if row.in.UpdatedAt.Before(r.FirstOutcomeAt) {
				r.FirstOutcomeAt = row.in.UpdatedAt
			}
			if row.in.UpdatedAt.After(r.LastOutcomeAt) {
				r.LastOutcomeAt = row.in.UpdatedAt
			}
			n++
		}
		gen, err := tx.NextSequence("metadata_receipt_generation")
		if err != nil {
			return err
		}
		r.Generation = gen
		r.ReceiptID = receiptDigest(r)
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if len(raw) > maxReceiptBytes {
			return errors.New("deletion receipt exceeds byte bound")
		}
		if err := tx.PutRaw(receiptBucket, r.ReceiptID, raw); err != nil {
			return err
		}
		if verified, err := readReceipt(tx, r.ReceiptID); err != nil {
			return err
		} else if verified == nil {
			return errors.New("new receipt was not stored")
		}
		if err := tx.PutRaw(receiptExpiry, store.TimeKey(r.LastOutcomeAt)+"\x00"+r.ReceiptID, []byte(r.ReceiptID)); err != nil {
			return err
		}
		batched, err := checkRangeBatch(tx, r, rangeBudget)
		if err != nil {
			return err
		}
		for _, run := range r.Runs {
			if !batched {
				if err := checkRangeInsert(tx, r, run); err != nil {
					return err
				}
			}
			key := receiptPrefix(r) + fmt.Sprintf("%016x", run.From) + "\x00" + r.ReceiptID
			if err := tx.Put(receiptRangeBucket, key, receiptRange{To: run.To, Receipt: r.ReceiptID}); err != nil {
				return err
			}
		}
		for _, row := range rows[:n] {
			alias := row.in.Kind + "\x00" + row.in.Subject
			current := tx.GetRaw(bucketIntentOf, alias)
			if row.cohort {
				actual, yes, err := readLifecycleIntent(tx, row.in.Kind, row.in.Subject, current)
				if err != nil {
					return err
				}
				if !yes || actual == nil || actual.ID != row.in.ID {
					return errors.New("cohort outcome changed before receipt publication")
				}
			} else if row.paired {
				if current != nil {
					return errors.New("paired outcome already has an alias")
				}
				if err := removeCatalogPhase(tx, row.in); err != nil {
					return err
				}
			} else {
				if err := tx.Delete(bucketIntents, row.key); err != nil {
					return err
				}
			}
			if row.cohort || row.paired || string(current) == row.key {
				if row.in.State == contract.IntentDone {
					if err := tx.PutRaw(bucketIntentOf, alias, []byte(doneReferencePrefix+r.ReceiptID)); err != nil {
						return err
					}
				} else if err := tx.Delete(bucketIntentOf, alias); err != nil {
					return err
				}
			}

			if err := changeOutcomeRefs(tx, &row.in, -1); err != nil {
				return err
			}
			_, cohortRecord, err := tx.RecordLifecycleReference(row.in.Subject)
			if err != nil {
				return err
			}
			if !cohortRecord && row.record.DerivedExpiredAt != nil && tx.GetRaw(outcomeRefs, row.in.Subject) == nil {
				if err := tx.PutRaw(tombstoneDue, store.TimeKey(*row.record.DerivedExpiredAt)+"\x00"+row.in.Subject, []byte(row.record.Target)); err != nil {
					return err
				}
			}
			if err := countCompactedOutcome(tx, row.in.Target, row.in.State); err != nil {
				return err
			}
			stats.CompactedOutcomes++
		}
		stats.Receipts++
		rows = rows[n:]
	}
	return nil
}

// Horizon is the oldest promised derived-expiry time for individual
// tombstones, not an observation timestamp or proof that a given ID existed.
func (m *Metadata) Horizon() (time.Time, bool) {
	if m.cfg.Tombstones.LookupSeconds == 0 {
		return time.Time{}, false
	}
	return m.st.Now().Add(-seconds(m.cfg.Tombstones.LookupSeconds)), true
}
func (m *Metadata) Health() contract.ComponentHealth {
	h := contract.ComponentHealth{Component: "catalog_metadata", Status: "ok"}
	if !m.cfg.Enabled() {
		h.Detail = "metadata cleanup disabled; history is retained"
		return h
	}
	m.healthMu.RLock()
	stats, failed, ready := m.healthStats, m.healthFailed, m.healthReady
	m.healthMu.RUnlock()
	if failed {
		h.Status = "degraded"
		h.Detail = "metadata maintenance step failed; retrying, committed progress retained"
		return h
	}
	if !ready {
		h.Status = "degraded"
		h.Detail = "building bounded metadata protection indexes; no provenance removed yet"
		return h
	}
	h.LastSeen = &stats.LastPass
	h.Detail = fmt.Sprintf("%d outcomes compacted/retired; %d tombstones removed (%d directly after all horizons); %d receipts expired; %d legacy identity skips; %d protected skips", stats.CompactedOutcomes, stats.Tombstones, stats.DirectRetired, stats.ReceiptsExpired, stats.LegacyIdentity, stats.Protected)
	return h
}
