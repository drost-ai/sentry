package archive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/archive/segment"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// Cold reads (docs/e03-custody-contract.md section 8.5). After local
// eviction a record's envelope and bodies are read from the exact object
// version its custody row committed: the segment is opened (header,
// trailer and index authenticated, the payload key unwrapped through the
// key cache) and each entry is streamed with one ranged read, verified
// frame by frame and against its digest at the end. The store verifies the
// result again against the record's own catalog digests.
//
// Failures are classified for the API: an unreachable store or a denied
// read is store.ErrArchiveUnavailable, a missing version
// store.ErrCopyMissing (and queues custody reconciliation, which decides
// whether the record is lost), a payload key that cannot be unwrapped
// store.ErrKeyUnavailable, and bytes that fail verification
// store.ErrIntegrity.
//
// Opened segment indexes are cached briefly (they hold the unwrapped
// payload key, like the key cache, and the entries' plaintext digests):
// at most coldCacheEntries for coldCacheTTL, in memory only.
type Cold struct {
	st       *store.Store
	reader   objstore.Store
	keys     keys.Provider
	locate   func(evidenceID string) (Location, error)
	locateTx func(*store.Tx, string) (Location, error)
	missing  func(evidenceID string)

	mu   sync.Mutex
	open map[string]openSegment
}

// Location is the exact committed segment version holding a record.
type Location struct {
	SegmentID string
	ObjectKey string
	VersionID string
	Size      int64
	Target    string
	Class     string
}

type openSegment struct {
	seg *segment.Segment
	at  time.Time
}

const (
	coldCacheEntries = 32
	coldCacheTTL     = time.Minute
)

// NewCold creates the cold reader of routine archived copies over the
// archive's reader role.
func NewCold(st *store.Store, reader objstore.Store, kp keys.Provider) *Cold {
	c := &Cold{st: st, reader: reader, keys: kp, open: map[string]openSegment{}}
	c.locateTx, c.missing = c.locateCustodyTx, c.queueReconcile
	return c
}

// NewColdWith creates a cold reader over other segments (preserved
// copies): locate finds a record's segment version; missing (optional) is
// told when that version is not found.
func NewColdWith(st *store.Store, reader objstore.Store, kp keys.Provider, locate func(string) (Location, error), missing func(string)) *Cold {
	return &Cold{st: st, reader: reader, keys: kp, open: map[string]openSegment{}, locate: locate, missing: missing}
}

// Envelope returns an evicted record's archived envelope plaintext.
func (c *Cold) Envelope(ctx context.Context, evidenceID string) ([]byte, error) {
	r, err := c.OpenPart(ctx, evidenceID, "envelope")
	if err != nil {
		return nil, err
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, store.MaxEnvelopeBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > store.MaxEnvelopeBytes {
		return nil, fmt.Errorf("%w: archived envelope exceeds the bound", store.ErrIntegrity)
	}
	return data, nil
}

// OpenPart streams one archived entry of a record ("envelope" or a body
// part), verified as it is read.
func (c *Cold) OpenPart(ctx context.Context, evidenceID, part string) (io.ReadCloser, error) {
	var seg Location
	var err error
	release := func() {}
	if c.locateTx != nil {
		release, err = c.st.ViewArchivePayload(ctx, func(tx *store.Tx) error {
			var err error
			seg, err = c.locateTx(tx, evidenceID)
			return err
		})
	} else {
		seg, err = c.locate(evidenceID)
	}
	if err != nil {
		return nil, err
	}
	// Reconciliation may open a Store transaction. Release first on failures,
	// or it could wait behind a collector that is waiting for this reader.
	fail := func(err error) (io.ReadCloser, error) {
		release()
		return nil, c.classify(evidenceID, err)
	}
	s, err := c.segment(ctx, seg)
	if err != nil {
		return fail(err)
	}
	e, ok := s.Find(evidenceID, part)
	if !ok {
		return fail(fmt.Errorf("%w: archived segment %s has no entry %s/%s", store.ErrIntegrity, seg.SegmentID, evidenceID, part))
	}
	body, err := c.reader.GetRange(ctx, seg.ObjectKey, seg.VersionID, e.Offset, e.Length)
	if err != nil {
		return fail(&segment.ReadError{Err: err})
	}
	r, err := s.OpenEntryStream(e, body)
	if err != nil {
		body.Close()
		return fail(err)
	}
	return &coldEntry{c: c, evidenceID: evidenceID, r: r, body: body, release: release}, nil
}

type coldEntry struct {
	c          *Cold
	evidenceID string
	r          *segment.EntryReader
	body       io.ReadCloser
	release    func()
	terminal   error
}

func (e *coldEntry) Read(p []byte) (int, error) {
	if e.terminal != nil {
		return 0, e.terminal
	}
	n, err := e.r.Read(p)
	if err != nil {
		e.terminal = err
		e.release()
	}
	if err != nil && err != io.EOF {
		err = e.c.classify(e.evidenceID, err)
		e.terminal = err
	}
	return n, err
}

func (e *coldEntry) Close() error {
	err := e.body.Close()
	if e.terminal == nil {
		e.terminal = io.ErrClosedPipe
	}
	e.release()
	return err
}

// locateCustody finds the committed segment row holding a record's exact
// archived version.
func (c *Cold) locateCustodyTx(tx *store.Tx, evidenceID string) (Location, error) {
	var seg *Segment
	err := func() error {
		facts, err := tx.RecordFacts(evidenceID)
		if err != nil {
			return err
		}
		if !facts.Found {
			return fmt.Errorf("%w: no retained routine record", store.ErrCopyMissing)
		}
		if facts.Tombstone != nil {
			return store.ErrExpired
		}
		cu, err := GetCustody(tx, evidenceID)
		if err != nil {
			return err
		}
		if cu == nil || cu.VersionID == "" || cu.SegmentID == "" || cu.State == contract.ArchiveLost {
			return fmt.Errorf("%w: no committed archived copy", store.ErrCopyMissing)
		}
		seg, err = GetSegment(tx, cu.SegmentID)
		if err != nil {
			return err
		}
		if seg == nil || seg.State != StateCommitted || seg.VersionID != cu.VersionID {
			return fmt.Errorf("%w: the committed segment row is missing", store.ErrCopyMissing)
		}
		return nil
	}()
	if err != nil {
		return Location{}, err
	}
	return Location{SegmentID: seg.ID, ObjectKey: seg.ObjectKey, VersionID: seg.VersionID, Size: seg.Size, Target: seg.Target, Class: seg.Class}, nil
}

// segment opens (or reuses) a committed segment's verified index.
func (c *Cold) segment(ctx context.Context, seg Location) (*segment.Segment, error) {
	key := seg.SegmentID + "\x00" + seg.VersionID
	now := time.Now()
	c.mu.Lock()
	if o, ok := c.open[key]; ok && now.Sub(o.at) < coldCacheTTL {
		c.mu.Unlock()
		return o.seg, nil
	}
	c.mu.Unlock()
	ra := objstore.ReaderAt{Ctx: ctx, Store: c.reader, Key: seg.ObjectKey, VersionID: seg.VersionID, Size: seg.Size}
	s, err := segment.Open(ctx, ra, seg.Size, segment.Expect{SegmentID: seg.SegmentID, Installation: c.st.Installation(), Target: seg.Target, Class: seg.Class}, c.keys.Unwrap)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, o := range c.open {
		if now.Sub(o.at) >= coldCacheTTL {
			delete(c.open, k)
		}
	}
	for len(c.open) >= coldCacheEntries {
		oldest := ""
		for k, o := range c.open {
			if oldest == "" || o.at.Before(c.open[oldest].at) {
				oldest = k
			}
		}
		delete(c.open, oldest)
	}
	c.open[key] = openSegment{seg: s, at: now}
	return s, nil
}

// Purge drops every cached segment index.
func (c *Cold) Purge() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.open)
}

// classify maps a read failure to the store's retrieval errors.
func (c *Cold) classify(evidenceID string, err error) error {
	var re *segment.ReadError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.As(err, &re) && errors.Is(re.Err, objstore.ErrNotFound):
		if c.missing != nil {
			c.missing(evidenceID)
		}
		return fmt.Errorf("%w: %v", store.ErrCopyMissing, err)
	case errors.As(err, &re):
		return fmt.Errorf("%w: %v", store.ErrArchiveUnavailable, err)
	case keys.IsUnavailable(err):
		return fmt.Errorf("%w: %v", store.ErrKeyUnavailable, err)
	case errors.Is(err, segment.ErrIntegrity), errors.Is(err, segment.ErrBinding), errors.Is(err, keys.ErrMismatch):
		return fmt.Errorf("%w: %v", store.ErrIntegrity, err)
	}
	return fmt.Errorf("%w: %v", store.ErrArchiveUnavailable, err)
}

// missing queues custody reconciliation of a record whose archived
// version was not found: the reconciler checks the version itself before
// anything is declared lost.
func (c *Cold) queueReconcile(evidenceID string) {
	c.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, QueueCustody, work.LaneControl, evidenceID, c.st.Now(), custodyCheck{Remote: true})
	})
}
