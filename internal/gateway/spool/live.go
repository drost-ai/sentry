package spool

import (
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.etcd.io/bbolt"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// Live transactions (E02 EC-07, docs/e02-edge-contract.md section 3.4). A
// capture that is still open after LiveConfig.After, or whose part grows
// past SegmentBytes, is published incrementally: an open-stage record with
// the request head first, then immutable stream segments (each its own
// record with one sealed blob), then the final record with a manifest of
// every segment and the digest of each part's retained bytes. One publisher
// per transaction seals them in that order. Its progress is persisted, so
// a transaction cut short by a gateway restart is closed with an abandoned
// record naming exactly what was retained. The terminal record (final or
// abandoned) and the removal of that progress commit in one transaction, so
// a restart finds either an open checkpoint and no terminal record, or the
// terminal record and no checkpoint (EC-14 EL-04).

const bucketLive = "live"

// LiveConfig bounds live publication. Segments start at SegmentBytes, so
// the first evidence of a stream is small and early, and double with each
// cut up to MaxSegmentBytes, so a large stream is not thousands of records.
// A segment is also cut once it has waited SegmentInterval.
type LiveConfig struct {
	After           time.Duration
	SegmentBytes    int64
	MaxSegmentBytes int64
	SegmentInterval time.Duration
}

func (c *LiveConfig) defaults() {
	if c.After <= 0 {
		c.After = 250 * time.Millisecond
	}
	if c.SegmentBytes <= 0 {
		c.SegmentBytes = 64 << 10
	}
	if c.MaxSegmentBytes <= 0 || c.MaxSegmentBytes > contract.MaxSegmentBytes {
		c.MaxSegmentBytes = contract.MaxSegmentBytes
	}
	if c.MaxSegmentBytes < c.SegmentBytes {
		c.MaxSegmentBytes = c.SegmentBytes
	}
	if c.SegmentInterval <= 0 {
		c.SegmentInterval = 500 * time.Millisecond
	}
}

// OpenBuilder returns the open-stage record of a transaction as it stands.
type OpenBuilder func() contract.ProducerRecord

type liveState struct {
	cfg       LiveConfig
	requestID string
	parts     map[string]*livePart
	order     []string
	jobs      chan liveJob
	done      chan struct{}
	stopTick  chan struct{}
	pubErr    error
	manifests map[string]*contract.PartManifest
	openSeq   uint64
	template  []byte
	finalRes  chan sealResult
}

type livePart struct {
	seg      *Capture // holds the current segment's writer
	limit    int64    // size of the current segment
	index    int
	offset   int64
	curBytes int64
	segStart time.Time
	firstAt  time.Time
	hash     hash.Hash
}

type liveJob struct {
	open     *contract.ProducerRecord
	segment  *contract.ProducerRecord
	capture  *Capture
	part     string
	hashBlob []byte
	final    *contract.ProducerRecord
}

// EnableLive arms live publication for this capture: open builds the
// open-stage record if the transaction is still open after cfg.After (or
// grows past cfg.SegmentBytes first).
func (c *Capture) EnableLive(requestID string, cfg LiveConfig, open OpenBuilder) {
	cfg.defaults()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.liveCfg, c.liveReq, c.openBuilder = &cfg, requestID, open
	c.liveTimer = time.AfterFunc(cfg.After, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.finished && c.live == nil {
			c.goLiveLocked()
		}
	})
}

// Live reports whether the capture is publishing incrementally.
func (c *Capture) Live() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.live != nil
}

// LiveStarted reports that incremental publication has started or is
// building its first snapshot. A response header decision can use it
// without taking the capture lock used by that snapshot builder.
func (c *Capture) LiveStarted() bool {
	return c.liveStarted.Load()
}

// goLiveLocked starts publication: the parts written so far become each
// part's first segment, and the open-stage record is queued first.
func (c *Capture) goLiveLocked() {
	if c.openBuilder == nil || c.failed != "" {
		return
	}
	c.liveStarted.Store(true)
	open := c.openBuilder()
	tmpl, _ := json.Marshal(open)
	ls := &liveState{cfg: *c.liveCfg, requestID: c.liveReq, parts: map[string]*livePart{}, jobs: make(chan liveJob, 64),
		done: make(chan struct{}), stopTick: make(chan struct{}), manifests: map[string]*contract.PartManifest{}, template: tmpl, finalRes: make(chan sealResult, 1)}
	c.live = ls
	go c.publish()
	ls.jobs <- liveJob{open: &open}
	for part, pw := range c.parts {
		lp := &livePart{seg: &Capture{s: c.s, id: c.id, parts: map[string]*partWriter{part: pw}}, limit: ls.cfg.SegmentBytes, curBytes: pw.w.Size(), segStart: pw.opened, firstAt: pw.opened, hash: pw.hash}
		ls.parts[part] = lp
		ls.order = append(ls.order, part)
	}
	c.parts = map[string]*partWriter{}
	for _, part := range ls.order {
		if ls.parts[part].curBytes >= ls.parts[part].limit {
			c.cutLocked(part)
		}
	}
	go c.tick()
}

// writeLiveLocked appends to the part's current segment, cutting it when
// it reaches the segment size (a write larger than the room left is split,
// so no segment exceeds SegmentBytes).
func (c *Capture) writeLiveLocked(part string, p []byte) {
	for len(p) > 0 && c.failed == "" {
		room := c.live.cfg.SegmentBytes
		if lp := c.live.parts[part]; lp != nil {
			room = lp.limit - lp.curBytes
		}
		n := int64(len(p))
		if n > room {
			n = room
		}
		c.writeSegmentLocked(part, p[:n])
		p = p[n:]
	}
}

func (c *Capture) writeSegmentLocked(part string, p []byte) {
	ls := c.live
	lp := ls.parts[part]
	if lp == nil {
		lp = &livePart{hash: sha256.New(), limit: ls.cfg.SegmentBytes}
		ls.parts[part] = lp
		ls.order = append(ls.order, part)
	}
	if lp.seg == nil {
		seg := &Capture{s: c.s, id: contract.NewID("bl")[3:], parts: map[string]*partWriter{}}
		if err := seg.openPartLocked(part); err != nil {
			c.failed = GapWriteErr
			return
		}
		lp.seg, lp.segStart = seg, time.Now()
		if lp.firstAt.IsZero() {
			lp.firstAt = lp.segStart
		}
	}
	pw := lp.seg.parts[part]
	if _, err := pw.w.Write(p); err != nil {
		c.failed = GapWriteErr
		return
	}
	lp.hash.Write(p)
	lp.curBytes += int64(len(p))
	c.s.used.Add(int64(len(p)))
	if lp.curBytes >= lp.limit {
		c.cutLocked(part)
	}
}

// cutLocked seals the part's current segment file and queues its record.
func (c *Capture) cutLocked(part string) {
	ls := c.live
	lp := ls.parts[part]
	if lp == nil || lp.seg == nil || lp.curBytes == 0 {
		return
	}
	pw := lp.seg.parts[part]
	if !pw.closed {
		pw.closed = true
		if err := pw.w.Close(); err != nil {
			c.failed = GapWriteErr
		}
	}
	state, _ := lp.hash.(encoding.BinaryMarshaler).MarshalBinary()
	now := time.Now().UTC()
	rec := contract.ProducerRecord{
		Format: contract.FormatProducerRecordV2, Kind: contract.KindStreamSegment, CapturePolicy: c.s.policy,
		ObservedAt: lp.segStart.UTC(), CompletedAt: now, Completeness: contract.Completeness{Status: contract.CompletenessComplete},
		Segment: &contract.StreamSegment{RequestID: ls.requestID, Part: part, Index: lp.index, Offset: lp.offset, Length: pw.w.Size(), SHA256: pw.w.Digest(), FirstByteAt: lp.firstAt.UTC()},
		Blobs:   []contract.BlobRef{{Part: part, SHA256: pw.w.Digest(), Size: pw.w.Size()}},
	}
	if rec.CompletedAt.Before(rec.ObservedAt) {
		rec.ObservedAt = rec.CompletedAt
	}
	ls.jobs <- liveJob{segment: &rec, capture: lp.seg, part: part, hashBlob: state}
	lp.offset += lp.curBytes
	lp.index++
	lp.seg, lp.curBytes = nil, 0
	if lp.limit < ls.cfg.MaxSegmentBytes {
		lp.limit = min(lp.limit*2, ls.cfg.MaxSegmentBytes)
	}
}

// tick cuts segments that have waited SegmentInterval, so sparse streams
// (server-sent events, slow uploads) are published while open.
func (c *Capture) tick() {
	ls := c.live
	t := time.NewTicker(ls.cfg.SegmentInterval / 2)
	defer t.Stop()
	for {
		select {
		case <-ls.stopTick:
			return
		case now := <-t.C:
			c.mu.Lock()
			if c.finished {
				c.mu.Unlock()
				return
			}
			for _, part := range ls.order {
				if lp := ls.parts[part]; lp.seg != nil && lp.curBytes > 0 && now.Sub(lp.segStart) >= ls.cfg.SegmentInterval {
					c.cutLocked(part)
				}
			}
			c.mu.Unlock()
		}
	}
}

// publish seals the transaction's records in order and persists progress.
func (c *Capture) publish() {
	ls := c.live
	defer close(ls.done)
	for job := range ls.jobs {
		switch {
		case job.open != nil:
			seq, err := c.s.sealWith(c.s.NewCapture(), *job.open, func(tx *bbolt.Tx, seq uint64) error {
				return c.s.putLive(tx, &liveEntry{RequestID: ls.requestID, OpenSeq: seq, Template: ls.template, Parts: map[string]*contract.PartManifest{}, Hashes: map[string][]byte{}})
			})
			if err != nil {
				ls.pubErr = err
				continue
			}
			ls.openSeq = seq
		case job.segment != nil:
			if ls.pubErr != nil || ls.openSeq == 0 {
				job.capture.Abandon()
				continue
			}
			job.segment.Segment.OpenRecord = ls.openSeq
			sg := job.segment.Segment
			// The manifest update and the persisted live state commit in
			// the segment's own sealing transaction.
			_, err := c.s.sealWith(job.capture, *job.segment, func(tx *bbolt.Tx, seq uint64) error {
				m := ls.manifests[job.part]
				if m == nil {
					m = &contract.PartManifest{Part: job.part}
					ls.manifests[job.part] = m
				}
				m.Segments = append(m.Segments, contract.SegmentRef{Sequence: seq, Index: sg.Index, Offset: sg.Offset, Length: sg.Length, SHA256: sg.SHA256})
				m.SHA256 = hashOf(job.hashBlob)
				return c.s.saveLiveHashTx(tx, ls, job.part, job.hashBlob)
			})
			if err != nil {
				ls.pubErr = err
				continue
			}
		case job.final != nil:
			if ls.pubErr != nil {
				ls.finalRes <- sealResult{err: fmt.Errorf("live publication failed: %w", ls.pubErr)}
				return
			}
			rec := *job.final
			rec.HTTP.Stage = contract.StageFinal
			rec.HTTP.Segments = c.s.manifestList(ls)
			rec.Blobs = []contract.BlobRef{}
			seq, err := c.s.sealWith(c.s.NewCapture(), rec, c.s.endLiveTx(ls.requestID))
			ls.finalRes <- sealResult{seq: seq, err: err}
			return
		}
	}
}

func hashOf(state []byte) string {
	h := sha256.New()
	if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Spool) manifestList(ls *liveState) []contract.PartManifest {
	var out []contract.PartManifest
	for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody, contract.PartUpgradeClient, contract.PartUpgradeServer} {
		if m := ls.manifests[part]; m != nil && len(m.Segments) > 0 {
			out = append(out, *m)
		}
	}
	return out
}

// finishLiveLocked cuts the remaining bytes of every part and returns each
// part's total size and digest for the final record's accounting.
func (c *Capture) finishLiveLocked() map[string]PartInfo {
	ls := c.live
	out := map[string]PartInfo{}
	for _, part := range ls.order {
		c.cutLocked(part)
		lp := ls.parts[part]
		if lp.offset > 0 {
			out[part] = PartInfo{Size: lp.offset, SHA256: hex.EncodeToString(lp.hash.Sum(nil))}
		}
	}
	close(ls.stopTick)
	return out
}

// sealFinal queues the final record after every segment and waits for it.
func (c *Capture) sealFinal(rec contract.ProducerRecord) (uint64, error) {
	ls := c.live
	ls.jobs <- liveJob{final: &rec}
	close(ls.jobs)
	res := <-ls.finalRes
	<-ls.done
	return res.seq, res.err
}

// liveEntry is the persisted progress of one live transaction.
type liveEntry struct {
	RequestID string                            `json:"request_id"`
	OpenSeq   uint64                            `json:"open_seq"`
	Template  []byte                            `json:"template"`
	Parts     map[string]*contract.PartManifest `json:"parts"`
	Hashes    map[string][]byte                 `json:"hashes"`
}

func liveContext(requestID string) string { return "spool/live/" + requestID }

func (s *Spool) loadLive(tx *bbolt.Tx, requestID string) (*liveEntry, error) {
	raw := tx.Bucket([]byte(bucketLive)).Get([]byte(requestID))
	if raw == nil {
		return nil, nil
	}
	plain, err := seal.OpenBytes(s.key, liveContext(requestID), raw, 64<<20)
	if err != nil {
		return nil, err
	}
	var e liveEntry
	return &e, json.Unmarshal(plain, &e)
}

func (s *Spool) putLive(tx *bbolt.Tx, e *liveEntry) error {
	plain, _ := json.Marshal(e)
	sealed, err := seal.SealBytes(s.key, liveContext(e.RequestID), plain)
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(bucketLive)).Put([]byte(e.RequestID), sealed)
}

func (s *Spool) saveLiveHashTx(tx *bbolt.Tx, ls *liveState, part string, state []byte) error {
	e, err := s.loadLive(tx, ls.requestID)
	if err != nil || e == nil {
		return err
	}
	m := *ls.manifests[part]
	m.Segments = append([]contract.SegmentRef(nil), m.Segments...)
	e.Parts[part], e.Hashes[part] = &m, state
	return s.putLive(tx, e)
}

func (s *Spool) deleteLive(requestID string) {
	s.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket([]byte(bucketLive)).Delete([]byte(requestID)) })
}

// endLiveTx removes a live transaction's checkpoint inside the sealing
// transaction of its terminal record.
func (s *Spool) endLiveTx(requestID string) func(*bbolt.Tx, uint64) error {
	return func(tx *bbolt.Tx, _ uint64) error { return tx.Bucket([]byte(bucketLive)).Delete([]byte(requestID)) }
}

// committedTerminals returns the request IDs among entries whose final or
// abandoned record is already in the spool. A checkpoint can outlive its
// terminal record only in a spool written before the two committed
// together; such a transaction already has its one terminal outcome.
func (s *Spool) committedTerminals(entries []*liveEntry) (map[string]bool, error) {
	open := map[string]bool{}
	from := uint64(0)
	for _, e := range entries {
		open[e.RequestID] = true
		if from == 0 || e.OpenSeq < from {
			from = e.OpenSeq
		}
	}
	out := map[string]bool{}
	if len(open) == 0 {
		return out, nil
	}
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket([]byte(bucketRecords)).Cursor()
		for k, v := c.Seek(seqKey(from + 1)); k != nil; k, v = c.Next() {
			var r record
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			plain, err := seal.OpenBytes(s.key, envelopeContext(s.epoch, r.Seq), r.Envelope, 8<<20)
			if err != nil {
				return fmt.Errorf("spool record %d: %w", r.Seq, err)
			}
			var rec contract.ProducerRecord
			if err := json.Unmarshal(plain, &rec); err != nil {
				return err
			}
			if h := rec.HTTP; h != nil && open[h.RequestID] && (h.Stage == contract.StageFinal || h.Stage == contract.StageAbandoned) {
				out[h.RequestID] = true
			}
		}
		return nil
	})
	return out, err
}

// recoverLive closes transactions that were live when the previous process
// stopped: each gets an abandoned record listing the segments that were
// sealed; bytes after the last sealed segment were not retained.
func (s *Spool) recoverLive() error {
	var entries []*liveEntry
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucketLive))
		if err != nil {
			return err
		}
		return b.ForEach(func(k, _ []byte) error {
			e, err := s.loadLive(tx, string(k))
			if err != nil {
				return fmt.Errorf("live transaction %s: %w", k, err)
			}
			entries = append(entries, e)
			return nil
		})
	})
	if err != nil {
		return err
	}
	s.pendingAbandoned = entries
	return nil
}

// sealAbandoned seals the abandoned records found by recoverLive. It runs
// once the sealer is running.
func (s *Spool) sealAbandoned() {
	defer func() { s.pendingAbandoned = nil }()
	terminal, err := s.committedTerminals(s.pendingAbandoned)
	if err != nil {
		// Without knowing which transactions already ended, sealing an
		// abandoned record could contradict a committed final one.
		return
	}
	for _, e := range s.pendingAbandoned {
		if e.OpenSeq == 0 || terminal[e.RequestID] {
			s.deleteLive(e.RequestID)
			continue
		}
		var rec contract.ProducerRecord
		if err := json.Unmarshal(e.Template, &rec); err != nil || rec.HTTP == nil {
			s.deleteLive(e.RequestID)
			continue
		}
		now := s.clock()
		rec.HTTP.Stage = contract.StageAbandoned
		rec.CompletedAt = now
		rec.Completeness = contract.Completeness{Status: contract.CompletenessIncomplete, Reasons: []string{"abandoned_gateway_restart"}}
		rec.Blobs = []contract.BlobRef{}
		rec.HTTP.Segments = nil
		bodies := map[string]*contract.BodyAccounting{contract.PartRequestBody: &rec.HTTP.Request.Body, contract.PartResponseBody: &rec.HTTP.Response.Body}
		for _, acct := range bodies {
			acct.Complete, acct.Termination, acct.Retained, acct.SHA256, acct.Part = false, contract.TermGatewayRestart, 0, "", ""
		}
		for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody, contract.PartUpgradeClient, contract.PartUpgradeServer} {
			m := e.Parts[part]
			if m == nil || len(m.Segments) == 0 {
				continue
			}
			m.SHA256 = hashOf(e.Hashes[part])
			rec.HTTP.Segments = append(rec.HTTP.Segments, *m)
			if acct := bodies[part]; acct != nil {
				acct.Retained, acct.SHA256, acct.Part = m.Retained(), m.SHA256, part
				if acct.Received < acct.Retained {
					acct.Received = acct.Retained
				}
			}
		}
		if _, err := s.sealWith(s.NewCapture(), rec, s.endLiveTx(e.RequestID)); err == nil {
			s.abandonedLive.Add(1)
		}
	}
}

// openPartLocked creates the part's file and sealing writer.
func (c *Capture) openPartLocked(part string) error {
	path := filepath.Join(c.s.dir, "open", c.id+"."+part+".ssb")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w, err := seal.NewWriter(f, c.s.key, "spool/"+c.id+"/"+part)
	if err != nil {
		f.Close()
		return err
	}
	c.parts[part] = &partWriter{f: f, w: w, path: path, hash: sha256.New(), opened: time.Now()}
	return nil
}

var errLiveClosed = errors.New("live transaction already finished")

var _ = sync.Mutex{}
var _ = errLiveClosed
