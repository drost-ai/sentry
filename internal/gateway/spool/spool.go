// Package spool is the gateway's encrypted local producer spool and outbox.
// Captured bytes are sealed (SSB1, gateway spool key) while the request is in
// flight; when the transaction ends the capture is sealed into a record with
// the next sequence of the spool's epoch. The producer uploads sealed records
// in sequence order and deletes them only after the platform acknowledges a
// local-durable commit.
//
// The spool is owned by one gateway process (bbolt file lock). It is not the
// platform catalog and holds no platform or admin credentials.
package spool

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.etcd.io/bbolt"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/durable"
	"github.com/drost-ai/sentry/internal/seal"
)

const (
	bucketMeta    = "meta"
	bucketRecords = "records"
)

// Gap reasons recorded when traffic is handled without durable capture.
// GapConnSuppressed counts connection records dropped by the rate limit
// (its requests field counts connections, not HTTP requests).
const (
	GapCapacity       = "spool_capacity"
	GapWriteErr       = "spool_write_error"
	GapAbandoned      = "abandoned_in_flight"
	GapConnSuppressed = "connection_records_suppressed"
)

// Connection record rate limit: a sustained rate and a burst, so a flood of
// failed handshakes cannot fill the spool with metadata.
const (
	connRecordRate  = 50
	connRecordBurst = 200
)

// Options configure Open.
type Options struct {
	Dir          string
	KeyFile      string
	Installation string
	Target       string
	Producer     string
	MaxBytes     int64
	Clock        func() time.Time
	// CapturePolicy stamps gap records with the gateway's capture policy.
	CapturePolicy contract.CapturePolicyRef
	// FailWrites is a test fault: when set, capture writes fail as if the
	// disk returned errors.
	FailWrites *atomic.Bool
}

// Stats summarizes spool state for health reporting.
type Stats struct {
	Epoch          string `json:"epoch"`
	LastSequence   uint64 `json:"last_sequence"`
	PendingRecords int    `json:"pending_records"`
	UsedBytes      int64  `json:"used_bytes"`
	MaxBytes       int64  `json:"max_bytes"`
	Delivered      uint64 `json:"delivered_records"`
	Rejected       uint64 `json:"rejected_records"`
	GapRequests    int64  `json:"gap_requests_pending"`
	// GapTotals counts, by reason, every request handled without durable
	// capture since the spool opened (pending and already recorded gaps);
	// OldestPendingAt is the seal time of the oldest record not yet
	// delivered (nil: none).
	GapTotals       map[string]GapCount `json:"gap_totals"`
	OldestPendingAt *time.Time          `json:"oldest_pending_at,omitempty"`
	AbandonedOnOpen int                 `json:"abandoned_in_flight_on_open"`
	OrphansOnOpen   int                 `json:"orphan_files_on_open"`
	AbandonedLive   int                 `json:"abandoned_live_transactions"`
}

// Spool is an open producer spool.
type Spool struct {
	db         *bbolt.DB
	dir        string
	key        *seal.Key
	inst       string
	target     string
	producer   string
	epoch      string
	maxBytes   int64
	used       atomic.Int64
	clock      func() time.Time
	failWrites *atomic.Bool
	policy     contract.CapturePolicyRef

	sealQ    chan *sealJob
	notifyMu sync.Mutex
	notifyCh chan struct{}

	gapMu     sync.Mutex
	gaps      map[string]*contract.CaptureGap
	gapTotals map[string]*GapCount

	abandoned int
	orphans   int

	connMu     sync.Mutex
	connTokens float64
	connLast   time.Time

	// Live transactions open when the previous process stopped, closed
	// with abandoned records once the sealer runs.
	pendingAbandoned []*liveEntry
	abandonedLive    atomic.Int64
	// SelfCheck, when set, sees every record just before it is sealed.
	SelfCheck func(*contract.ProducerRecord)
}

type record struct {
	Seq       uint64           `json:"seq"`
	CaptureID string           `json:"capture_id"`
	Envelope  []byte           `json:"envelope"`
	Parts     map[string]int64 `json:"parts"`
	State     string           `json:"state"` // sealed | rejected
	SealedAt  time.Time        `json:"sealed_at"`
	Error     string           `json:"error,omitempty"`
}

// Open opens or creates the spool. Captures that were open when the previous
// process stopped are deleted and accounted as an abandoned_in_flight gap.
func Open(opts Options) (*Spool, error) {
	for _, n := range []string{opts.Installation, opts.Target, opts.Producer} {
		if !contract.ValidName(n) {
			return nil, errors.New("spool: installation, target and producer must match the name grammar")
		}
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := seal.CheckPrivateDir(opts.Dir); err != nil {
		return nil, err
	}
	key, err := seal.LoadKeyFile(opts.KeyFile)
	if err != nil {
		return nil, err
	}
	for _, sub := range []string{"open", "sealed"} {
		if err := os.MkdirAll(filepath.Join(opts.Dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	db, err := bbolt.Open(filepath.Join(opts.Dir, "spool.db"), 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		if errors.Is(err, bbolt.ErrTimeout) {
			return nil, errors.New("spool is locked by another gateway process")
		}
		return nil, err
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	failWrites := opts.FailWrites
	if failWrites == nil {
		failWrites = &atomic.Bool{}
	}
	s := &Spool{
		db: db, dir: opts.Dir, key: key, inst: opts.Installation, target: opts.Target, producer: opts.Producer,
		maxBytes: opts.MaxBytes, clock: clock, failWrites: failWrites, policy: opts.CapturePolicy, sealQ: make(chan *sealJob, 256),
		notifyCh: make(chan struct{}), gaps: map[string]*contract.CaptureGap{}, gapTotals: map[string]*GapCount{},
	}
	if err := s.initMeta(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.recover(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.recoverLive(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Spool) initMeta() error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucketMeta))
		if err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists([]byte(bucketRecords)); err != nil {
			return err
		}
		check := func(key, want string) error {
			if v := b.Get([]byte(key)); v != nil {
				if string(v) != want {
					return fmt.Errorf("spool belongs to %s %q, not %q", key, v, want)
				}
				return nil
			}
			return b.Put([]byte(key), []byte(want))
		}
		for k, v := range map[string]string{"installation": s.inst, "target": s.target, "producer": s.producer, "key_id": s.key.ID()} {
			if err := check(k, v); err != nil {
				return err
			}
		}
		if v := b.Get([]byte("epoch")); v != nil {
			s.epoch = string(v)
			return nil
		}
		s.epoch = contract.NewEpoch()
		return b.Put([]byte("epoch"), []byte(s.epoch))
	})
}

func (s *Spool) recover() error {
	openDir := filepath.Join(s.dir, "open")
	entries, err := os.ReadDir(openDir)
	if err != nil {
		return err
	}
	captures := map[string]bool{}
	for _, e := range entries {
		captures[strings.SplitN(e.Name(), ".", 2)[0]] = true
		if err := os.Remove(filepath.Join(openDir, e.Name())); err != nil {
			return err
		}
	}
	s.abandoned = len(captures)
	if s.abandoned > 0 {
		now := s.clock()
		s.gaps[GapAbandoned] = &contract.CaptureGap{Reason: GapAbandoned, FirstAt: now, LastAt: now, Requests: int64(s.abandoned)}
		s.countGap(GapAbandoned, int64(s.abandoned), 0, 0)
	}
	referenced := map[string]bool{}
	err = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(bucketRecords)).ForEach(func(_, v []byte) error {
			var r record
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			referenced[r.CaptureID] = true
			return nil
		})
	})
	if err != nil {
		return err
	}
	sealedDir := filepath.Join(s.dir, "sealed")
	files, err := os.ReadDir(sealedDir)
	if err != nil {
		return err
	}
	for _, f := range files {
		id := strings.SplitN(f.Name(), ".", 2)[0]
		path := filepath.Join(sealedDir, f.Name())
		if !referenced[id] {
			// Renamed into sealed/ but the sealing transaction never
			// committed: the capture is lost and recorded as a gap.
			os.Remove(path)
			s.orphans++
			continue
		}
		if info, err := f.Info(); err == nil {
			s.used.Add(info.Size())
		}
	}
	if s.orphans > 0 {
		now := s.clock()
		g := s.gaps[GapAbandoned]
		if g == nil {
			g = &contract.CaptureGap{Reason: GapAbandoned, FirstAt: now, LastAt: now}
			s.gaps[GapAbandoned] = g
		}
		g.Requests += int64(s.orphans)
		s.countGap(GapAbandoned, int64(s.orphans), 0, 0)
	}
	return nil
}

// RecordConnection seals a connection record (metadata of a connection that
// produced no HTTP transaction). Beyond the rate limit, or when the spool
// cannot admit durable capture, the connection is counted in a capture gap
// instead. It does not block the caller.
func (s *Spool) RecordConnection(c contract.ConnectionRecord) {
	if !s.allowConnRecord() {
		s.RecordGap(GapConnSuppressed, false)
		return
	}
	if ok, reason := s.Admit(); !ok {
		s.RecordGap(reason, false)
		return
	}
	rec := contract.ProducerRecord{
		Format: contract.FormatProducerRecordV2, Kind: contract.KindConnection, CapturePolicy: s.policy,
		ObservedAt: c.AcceptedAt, CompletedAt: c.ClosedAt,
		Completeness: contract.Completeness{Status: contract.CompletenessIncomplete, Reasons: []string{"no_http_transaction"}},
		Conn:         &c, Blobs: []contract.BlobRef{},
	}
	if rec.CompletedAt.Before(rec.ObservedAt) {
		rec.CompletedAt = rec.ObservedAt
	}
	go s.Seal(s.NewCapture(), rec)
}

func (s *Spool) allowConnRecord() bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	now := s.clock()
	if s.connLast.IsZero() {
		s.connTokens = connRecordBurst
	} else {
		s.connTokens = min(connRecordBurst, s.connTokens+now.Sub(s.connLast).Seconds()*connRecordRate)
	}
	s.connLast = now
	if s.connTokens < 1 {
		return false
	}
	s.connTokens--
	return true
}

// Epoch returns the spool epoch.
func (s *Spool) Epoch() string { return s.epoch }

// Close stops accepting work and closes the database. Call after the sealer
// has drained (Run returned).
func (s *Spool) Close() error { return s.db.Close() }

// Admit reports whether a new transaction can be captured durably.
func (s *Spool) Admit() (bool, string) {
	if s.failWrites.Load() {
		return false, GapWriteErr
	}
	if s.maxBytes > 0 && s.used.Load() >= s.maxBytes {
		return false, GapCapacity
	}
	return true, ""
}

// RecordGap accounts a request handled without durable capture.
func (s *Spool) RecordGap(reason string, forwarded bool) {
	s.gapMu.Lock()
	defer s.gapMu.Unlock()
	now := s.clock()
	g := s.gaps[reason]
	if g == nil {
		g = &contract.CaptureGap{Reason: reason, FirstAt: now}
		s.gaps[reason] = g
	}
	g.LastAt = now
	g.Requests++
	if forwarded {
		g.ForwardedRequests++
		s.countGap(reason, 1, 1, 0)
	} else {
		g.RejectedRequests++
		s.countGap(reason, 1, 0, 1)
	}
}

// GapCount is a cumulative count of requests handled without durable
// capture, for one reason.
type GapCount struct {
	Requests  int64 `json:"requests"`
	Forwarded int64 `json:"forwarded"`
	Rejected  int64 `json:"rejected"`
}

// countGap adds to the cumulative gap counts (callers hold gapMu, or run
// before the spool is shared).
func (s *Spool) countGap(reason string, requests, forwarded, rejected int64) {
	t := s.gapTotals[reason]
	if t == nil {
		t = &GapCount{}
		s.gapTotals[reason] = t
	}
	t.Requests += requests
	t.Forwarded += forwarded
	t.Rejected += rejected
}

func (s *Spool) notify() {
	s.notifyMu.Lock()
	close(s.notifyCh)
	s.notifyCh = make(chan struct{})
	s.notifyMu.Unlock()
}

// Changed returns a channel closed when a record is sealed.
func (s *Spool) Changed() <-chan struct{} {
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	return s.notifyCh
}

// Capture accumulates the sealed parts of one in-flight transaction.
type Capture struct {
	s       *Spool
	id      string
	mu      sync.Mutex
	parts   map[string]*partWriter
	failed  string
	tracked bool

	// Live publication (live.go).
	liveCfg     *LiveConfig
	liveReq     string
	openBuilder OpenBuilder
	liveTimer   *time.Timer
	live        *liveState
	finished    bool
	written     int64
}

type partWriter struct {
	f      *os.File
	w      *seal.Writer
	path   string
	err    error
	closed bool
	hash   hash.Hash
	opened time.Time
}

// PartInfo is the sealed size and plaintext digest of one part.
type PartInfo struct {
	Size   int64
	SHA256 string
}

// NewCapture starts a capture.
func (s *Spool) NewCapture() *Capture {
	return &Capture{s: s, id: contract.NewID("bl")[3:], parts: map[string]*partWriter{}}
}

// TrackedCapture starts a capture of client traffic and leaves a marker
// for it in open/ until its record is sealed or it is abandoned, so a
// gateway that dies first accounts for it in the abandoned_in_flight gap
// even when it captured no body bytes (E03 SC-05). The marker is not
// synced: it survives a process crash, not a power loss.
func (s *Spool) TrackedCapture() *Capture {
	c := s.NewCapture()
	if err := os.WriteFile(c.markerPath(), nil, 0o600); err != nil {
		c.failed = GapWriteErr
	}
	c.tracked = true
	return c
}

func (c *Capture) markerPath() string { return filepath.Join(c.s.dir, "open", c.id+".capture") }

func (c *Capture) untrack() {
	if c.tracked {
		os.Remove(c.markerPath())
	}
}

// ID returns the capture's random identifier.
func (c *Capture) ID() string { return c.id }

// Writer returns a writer for part. Writes never fail toward the caller:
// a capture failure is recorded on the capture (and makes the record
// incomplete) instead of breaking the proxied stream.
func (c *Capture) Writer(part string) io.Writer {
	return captureWriter{c: c, part: part}
}

type captureWriter struct {
	c    *Capture
	part string
}

func (w captureWriter) Write(p []byte) (int, error) {
	w.c.write(w.part, p)
	return len(p), nil
}

func (c *Capture) write(part string, p []byte) {
	if len(p) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed != "" {
		return
	}
	if c.s.failWrites.Load() {
		c.failed = GapWriteErr
		return
	}
	if c.live != nil {
		c.writeLiveLocked(part, p)
		return
	}
	pw := c.parts[part]
	if pw == nil {
		if err := c.openPartLocked(part); err != nil {
			c.failed = GapWriteErr
			return
		}
		pw = c.parts[part]
	}
	if _, err := pw.w.Write(p); err != nil {
		c.failed = GapWriteErr
		return
	}
	pw.hash.Write(p)
	c.s.used.Add(int64(len(p)))
	c.written += int64(len(p))
	// A large transaction goes live before its timer, so its bytes are
	// published in segments rather than held to the end.
	if c.liveCfg != nil && !c.finished && pw.w.Size() >= c.liveCfg.SegmentBytes {
		c.goLiveLocked()
	}
}

// Failed returns the capture failure reason, if any.
func (c *Capture) Failed() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failed
}

// Finish seals the final frame of every part and returns their digests. A
// part that was never written is absent.
func (c *Capture) Finish() map[string]PartInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.finished = true
	if c.liveTimer != nil {
		c.liveTimer.Stop()
	}
	if c.live != nil {
		return c.finishLiveLocked()
	}
	out := map[string]PartInfo{}
	for part, pw := range c.parts {
		if !pw.closed {
			pw.closed = true
			if err := pw.w.Close(); err != nil && c.failed == "" {
				c.failed = GapWriteErr
			}
		}
		out[part] = PartInfo{Size: pw.w.Size(), SHA256: pw.w.Digest()}
	}
	return out
}

// Abandon deletes the capture's files.
func (c *Capture) Abandon() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.untrack()
	for _, pw := range c.parts {
		pw.f.Close()
		os.Remove(pw.path)
		c.s.used.Add(-pw.w.Size())
	}
	c.parts = map[string]*partWriter{}
}

type sealJob struct {
	capture *Capture
	rec     contract.ProducerRecord
	done    chan sealResult
	// onSealed runs inside the sealing transaction (live state updates
	// ride on the record's own commit).
	onSealed func(tx *bbolt.Tx, seq uint64) error
}

type sealResult struct {
	seq uint64
	err error
}

// ErrClosed is returned after the sealer stopped.
var ErrClosed = errors.New("spool sealer stopped")

// Seal queues a finished capture with its record. Identity and sealed_at are
// assigned by the sealer. It returns once the record is durable in the spool
// (fsync of the part files and the spool transaction).
func (s *Spool) Seal(c *Capture, rec contract.ProducerRecord) (uint64, error) {
	c.mu.Lock()
	live := c.live != nil && c.finished
	c.mu.Unlock()
	var seq uint64
	var err error
	if live {
		seq, err = c.sealFinal(rec)
	} else {
		seq, err = s.sealWith(c, rec, nil)
	}
	if err == nil {
		c.untrack()
	}
	return seq, err
}

func (s *Spool) sealWith(c *Capture, rec contract.ProducerRecord, onSealed func(*bbolt.Tx, uint64) error) (uint64, error) {
	job := &sealJob{capture: c, rec: rec, done: make(chan sealResult, 1), onSealed: onSealed}
	select {
	case s.sealQ <- job:
	case <-time.After(30 * time.Second):
		// The capture is lost: account for it now rather than at restart.
		c.Abandon()
		s.RecordGap(GapWriteErr, true)
		return 0, errors.New("spool sealer backlog")
	}
	res := <-job.done
	return res.seq, res.err
}

// Run is the sealer loop: it group-commits queued captures until stop is
// closed and the queue is drained.
func (s *Spool) Run(stop <-chan struct{}) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	if len(s.pendingAbandoned) > 0 {
		go s.sealAbandoned()
	}
	for {
		var batch []*sealJob
		select {
		case job := <-s.sealQ:
			batch = append(batch, job)
		drain:
			for len(batch) < 128 {
				select {
				case job := <-s.sealQ:
					batch = append(batch, job)
				default:
					break drain
				}
			}
			s.sealBatch(batch)
		case <-ticker.C:
			s.flushGaps()
		case <-stop:
			for {
				select {
				case job := <-s.sealQ:
					s.sealBatch([]*sealJob{job})
				default:
					s.flushGaps()
					return
				}
			}
		}
	}
}

func (s *Spool) sealBatch(batch []*sealJob) {
	sealedDir := filepath.Join(s.dir, "sealed")
	type prepared struct {
		job   *sealJob
		parts map[string]int64
		err   error
	}
	// Make every part file of the batch durable together (internal/durable:
	// one device flush for the batch and its directory entries where the
	// system allows it, concurrent per-file syncs otherwise), instead of one
	// capture's flush queueing behind another's (E03 SC-05: serial syncs
	// made a 500-request burst wait seconds to seal).
	var files []*os.File
	jobFiles := make([]int, len(batch))
	for i, job := range batch {
		job.capture.mu.Lock()
		for _, pw := range job.capture.parts {
			files = append(files, pw.f)
			jobFiles[i]++
		}
		job.capture.mu.Unlock()
	}
	// The part files' data is pushed to the drive now; the directory sync
	// after the renames below ends with the one device flush that makes
	// both durable before any record of the batch commits (a renamed file
	// without a committed record is an orphan, removed and counted as a gap
	// at open).
	syncErr0 := durable.Push(files)
	var ready []prepared
	for i, job := range batch {
		p := prepared{job: job, parts: map[string]int64{}}
		if jobFiles[i] > 0 {
			p.err = syncErr0
		}
		job.capture.mu.Lock()
		for part, pw := range job.capture.parts {
			pw.f.Close()
			final := filepath.Join(sealedDir, job.capture.id+"."+part+".ssb")
			if p.err == nil {
				p.err = os.Rename(pw.path, final)
			}
			pw.path = final
			p.parts[part] = pw.w.Size()
		}
		job.capture.mu.Unlock()
		ready = append(ready, p)
	}
	syncErr := durable.SyncDirs([]string{sealedDir})
	results := make([]sealResult, len(ready))
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketRecords))
		for i, p := range ready {
			if p.err != nil || syncErr != nil {
				results[i].err = errors.Join(p.err, syncErr)
				continue
			}
			seq, err := b.NextSequence()
			if err != nil {
				return err
			}
			rec := p.job.rec
			rec.Identity = contract.EvidenceIdentity{Installation: s.inst, Target: s.target, Producer: s.producer, Epoch: s.epoch, Sequence: seq}
			rec.SealedAt = s.clock()
			if rec.SealedAt.Before(rec.CompletedAt) {
				rec.SealedAt = rec.CompletedAt
			}
			if s.SelfCheck != nil {
				s.SelfCheck(&rec)
			}
			plain, err := json.Marshal(rec)
			if err != nil {
				return err
			}
			env, err := seal.SealBytes(s.key, envelopeContext(s.epoch, seq), plain)
			if err != nil {
				return err
			}
			data, _ := json.Marshal(record{Seq: seq, CaptureID: p.job.capture.id, Envelope: env, Parts: p.parts, State: "sealed", SealedAt: rec.SealedAt})
			if err := b.Put(seqKey(seq), data); err != nil {
				return err
			}
			if p.job.onSealed != nil {
				if err := p.job.onSealed(tx, seq); err != nil {
					return err
				}
			}
			results[i].seq = seq
		}
		return nil
	})
	for i, p := range ready {
		if err != nil && results[i].err == nil {
			results[i] = sealResult{err: err}
		}
		if results[i].err != nil {
			p.job.capture.Abandon()
			s.RecordGap(GapWriteErr, true)
		}
		p.job.done <- results[i]
	}
	if err == nil {
		s.notify()
	}
}

// flushGaps seals accumulated gap counters as capture_gap records.
func (s *Spool) flushGaps() {
	s.gapMu.Lock()
	if len(s.gaps) == 0 {
		s.gapMu.Unlock()
		return
	}
	gaps := s.gaps
	s.gaps = map[string]*contract.CaptureGap{}
	s.gapMu.Unlock()
	var batch []*sealJob
	for reason, g := range gaps {
		rec := contract.ProducerRecord{
			Format: contract.FormatProducerRecordV2, Kind: contract.KindCaptureGap,
			CapturePolicy: s.policy,
			ObservedAt:    g.FirstAt, CompletedAt: g.LastAt,
			Completeness: contract.Completeness{Status: contract.CompletenessIncomplete, Reasons: []string{"capture_gap:" + reason}},
			Gap:          g, Blobs: []contract.BlobRef{},
		}
		batch = append(batch, &sealJob{capture: s.NewCapture(), rec: rec, done: make(chan sealResult, 1)})
	}
	s.sealBatch(batch)
}

func envelopeContext(epoch string, seq uint64) string {
	return fmt.Sprintf("spool/%s/%d/envelope", epoch, seq)
}

// Pending is a sealed record awaiting delivery.
type Pending struct {
	Seq    uint64
	Record contract.ProducerRecord
	// Reason is why the platform refused a rejected record (RejectedWindow).
	Reason    string
	s         *Spool
	captureID string
	parts     map[string]int64
}

// OpenPart opens one sealed part for streaming decryption.
func (p *Pending) OpenPart(part string) (io.ReadCloser, int64, error) {
	size, ok := p.parts[part]
	if !ok {
		return nil, 0, os.ErrNotExist
	}
	f, err := os.Open(filepath.Join(p.s.dir, "sealed", p.captureID+"."+part+".ssb"))
	if err != nil {
		return nil, 0, err
	}
	r, err := seal.Open(f, p.s.key, "spool/"+p.captureID+"/"+part)
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return readCloser{Reader: r, Closer: f}, size, nil
}

type readCloser struct {
	io.Reader
	io.Closer
}

// NextPending returns the lowest-sequence sealed record with seq > after.
func (s *Spool) NextPending(after uint64) (*Pending, error) {
	var out *Pending
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket([]byte(bucketRecords)).Cursor()
		for k, v := c.Seek(seqKey(after + 1)); k != nil; k, v = c.Next() {
			var r record
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			if r.State != "sealed" {
				continue
			}
			plain, err := seal.OpenBytes(s.key, envelopeContext(s.epoch, r.Seq), r.Envelope, 8<<20)
			if err != nil {
				return fmt.Errorf("spool record %d: %w", r.Seq, err)
			}
			p := &Pending{Seq: r.Seq, s: s, captureID: r.CaptureID, parts: r.Parts}
			if err := json.Unmarshal(plain, &p.Record); err != nil {
				return err
			}
			out = p
			return nil
		}
		return nil
	})
	return out, err
}

// PendingWindow returns up to n sealed records with seq > after, in
// sequence order (records the platform rejected are skipped).
func (s *Spool) PendingWindow(after uint64, n int) ([]*Pending, error) {
	return s.window(after, n, "sealed")
}

// RejectedWindow returns up to n records the platform permanently refused
// with seq > after, in sequence order, each with its reason.
func (s *Spool) RejectedWindow(after uint64, n int) ([]*Pending, error) {
	return s.window(after, n, "rejected")
}

func (s *Spool) window(after uint64, n int, state string) ([]*Pending, error) {
	var out []*Pending
	err := s.db.View(func(tx *bbolt.Tx) error {
		out = nil
		c := tx.Bucket([]byte(bucketRecords)).Cursor()
		for k, v := c.Seek(seqKey(after + 1)); k != nil && len(out) < n; k, v = c.Next() {
			var r record
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			if r.State != state {
				continue
			}
			plain, err := seal.OpenBytes(s.key, envelopeContext(s.epoch, r.Seq), r.Envelope, 8<<20)
			if err != nil {
				return fmt.Errorf("spool record %d: %w", r.Seq, err)
			}
			p := &Pending{Seq: r.Seq, Reason: r.Error, s: s, captureID: r.CaptureID, parts: r.Parts}
			if err := json.Unmarshal(plain, &p.Record); err != nil {
				return err
			}
			out = append(out, p)
		}
		return nil
	})
	return out, err
}

// MarkDeliveredMany removes records the platform acknowledged, in one
// spool transaction, then their sealed part files.
func (s *Spool) MarkDeliveredMany(seqs []uint64) error {
	var removed []record
	err := s.db.Update(func(tx *bbolt.Tx) error {
		removed = removed[:0]
		b := tx.Bucket([]byte(bucketRecords))
		for _, seq := range seqs {
			v := b.Get(seqKey(seq))
			if v == nil {
				continue
			}
			var r record
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			if err := b.Delete(seqKey(seq)); err != nil {
				return err
			}
			if err := incr(tx, "delivered"); err != nil {
				return err
			}
			removed = append(removed, r)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, r := range removed {
		s.removeParts(r)
	}
	return nil
}

// MarkDelivered removes a record the platform acknowledged as committed.
func (s *Spool) MarkDelivered(seq uint64) error {
	var r record
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketRecords))
		v := b.Get(seqKey(seq))
		if v == nil {
			return nil
		}
		if err := json.Unmarshal(v, &r); err != nil {
			return err
		}
		if err := b.Delete(seqKey(seq)); err != nil {
			return err
		}
		return incr(tx, "delivered")
	})
	if err != nil {
		return err
	}
	s.removeParts(r)
	return nil
}

// MarkRejected keeps a record the platform permanently refused, so it is
// visible to operators instead of silently dropped, and stops retrying it.
func (s *Spool) MarkRejected(seq uint64, reason string) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketRecords))
		v := b.Get(seqKey(seq))
		if v == nil {
			return nil
		}
		var r record
		if err := json.Unmarshal(v, &r); err != nil {
			return err
		}
		r.State = "rejected"
		if len(reason) > 256 {
			reason = reason[:256]
		}
		r.Error = reason
		data, _ := json.Marshal(r)
		if err := b.Put(seqKey(seq), data); err != nil {
			return err
		}
		return incr(tx, "rejected")
	})
}

func (s *Spool) removeParts(r record) {
	for part, size := range r.Parts {
		if os.Remove(filepath.Join(s.dir, "sealed", r.CaptureID+"."+part+".ssb")) == nil {
			s.used.Add(-size)
		}
	}
}

// Stats returns current counters.
func (s *Spool) Stats() Stats {
	st := Stats{Epoch: s.epoch, UsedBytes: s.used.Load(), MaxBytes: s.maxBytes, AbandonedOnOpen: s.abandoned, OrphansOnOpen: s.orphans, AbandonedLive: int(s.abandonedLive.Load())}
	s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketRecords))
		st.LastSequence = b.Sequence()
		b.ForEach(func(_, v []byte) error {
			var r record
			if json.Unmarshal(v, &r) == nil && r.State == "sealed" {
				st.PendingRecords++
				if st.OldestPendingAt == nil || r.SealedAt.Before(*st.OldestPendingAt) {
					at := r.SealedAt
					st.OldestPendingAt = &at
				}
			}
			return nil
		})
		meta := tx.Bucket([]byte(bucketMeta))
		st.Delivered = counter(meta, "delivered")
		st.Rejected = counter(meta, "rejected")
		return nil
	})
	s.gapMu.Lock()
	for _, g := range s.gaps {
		st.GapRequests += g.Requests
	}
	st.GapTotals = map[string]GapCount{}
	for reason, t := range s.gapTotals {
		st.GapTotals[reason] = *t
	}
	s.gapMu.Unlock()
	return st
}

func seqKey(seq uint64) []byte {
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = byte(seq)
		seq >>= 8
	}
	return b[:]
}

func incr(tx *bbolt.Tx, name string) error {
	meta := tx.Bucket([]byte(bucketMeta))
	n := counter(meta, name) + 1
	return meta.Put([]byte("count_"+name), []byte(fmt.Sprint(n)))
}

func counter(meta *bbolt.Bucket, name string) uint64 {
	var n uint64
	fmt.Sscan(string(meta.Get([]byte("count_"+name))), &n)
	return n
}
