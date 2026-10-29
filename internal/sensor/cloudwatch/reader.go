package cloudwatch

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"time"
)

// CheckpointFormat names the checkpoint encoding.
const CheckpointFormat = "drost.sentry.cloudwatch-checkpoint.v1"

// DefaultStreamPrefix is the stream prefix of EKS API server audit logs.
const DefaultStreamPrefix = "kube-apiserver-audit"

// MaxSeen bounds the provider event IDs remembered for deduplication.
const MaxSeen = 500_000

// Config scopes a reader to one log group and stream prefix.
type Config struct {
	LogGroup     string
	StreamPrefix string
	// Overlap is how far each poll re-reads before the last scanned time,
	// so events the provider makes available late are still read. An event
	// made available later than Overlap after its time can be missed.
	Overlap time.Duration
	// Lookback is how far before now the first poll without a checkpoint
	// starts (default Overlap).
	Lookback time.Duration
	// PageEvents is the page size (default 1000, at most 10,000).
	PageEvents int
	// MaxPages bounds the pages of one poll; an unfinished window resumes
	// at the next poll (default 20).
	MaxPages int
}

func (c *Config) defaults() {
	if c.StreamPrefix == "" {
		c.StreamPrefix = DefaultStreamPrefix
	}
	if c.Overlap <= 0 {
		c.Overlap = 10 * time.Minute
	}
	if c.Lookback <= 0 {
		c.Lookback = c.Overlap
	}
	if c.PageEvents <= 0 || c.PageEvents > MaxPageEvents {
		c.PageEvents = 1000
	}
	if c.MaxPages <= 0 {
		c.MaxPages = 20
	}
}

// Event is one provider log event.
type Event struct {
	ID, Stream string
	// Time is the event's own time (the API server's); Available is when
	// CloudWatch ingested it (the provider's availability time).
	Time, Available time.Time
	Message         []byte
}

// Result is one poll: the events not delivered before and the checkpoint
// to commit together with their records.
type Result struct {
	Events     []Event
	Checkpoint []byte
	// WindowStart and WindowEnd are the event-time range read.
	WindowStart, WindowEnd time.Time
	Pages                  int
	// Complete is false when the window was not read to its end (page
	// bound); the next poll continues it.
	Complete bool
	// Duplicates are provider events read again (overlap or repeats).
	Duplicates int
	// BeyondOverlap counts events made available later than Overlap after
	// their time; MaxDelay is the largest such provider delay seen.
	BeyondOverlap int
	MaxDelay      time.Duration
	// SeenTruncated: the deduplication bound was reached and the oldest
	// IDs were forgotten, so a repeat of those could be delivered again.
	SeenTruncated bool

	next state
}

type state struct {
	scannedTo int64 // ms
	seen      map[uint64]int64
	// resume continues an unfinished window (memory only).
	resume *resume
}

type resume struct {
	start, end int64
	token      string
}

// Lister is the FilterLogEvents call (Client implements it).
type Lister interface {
	FilterLogEvents(ctx context.Context, in FilterInput) (*FilterOutput, error)
}

// Reader polls one log group.
type Reader struct {
	cfg Config
	api Lister
	st  state
}

type checkpointWire struct {
	Format    string `json:"format"`
	LogGroup  string `json:"log_group"`
	Prefix    string `json:"stream_prefix"`
	ScannedTo int64  `json:"scanned_to_ms"`
	Seen      string `json:"seen"`
}

// ErrCheckpointScope means the checkpoint names another log group or
// stream prefix: the reader starts over instead of trusting it.
var ErrCheckpointScope = errors.New("cloudwatch checkpoint is for another log group or stream prefix")

// NewReader resumes from a committed checkpoint (nil to start at
// Lookback). A checkpoint for another scope is not used and is reported
// with ErrCheckpointScope alongside a usable reader.
func NewReader(cfg Config, api Lister, checkpoint []byte) (*Reader, error) {
	cfg.defaults()
	if cfg.LogGroup == "" {
		return nil, errors.New("cloudwatch reader needs a log group")
	}
	r := &Reader{cfg: cfg, api: api, st: state{seen: map[uint64]int64{}}}
	if len(checkpoint) == 0 {
		return r, nil
	}
	st, group, prefix, err := decodeCheckpoint(checkpoint)
	if err != nil {
		return r, err
	}
	if group != cfg.LogGroup || prefix != cfg.StreamPrefix {
		return r, ErrCheckpointScope
	}
	r.st = st
	return r, nil
}

// decodeCheckpoint parses a checkpoint.
func decodeCheckpoint(raw []byte) (state, string, string, error) {
	var w checkpointWire
	if err := json.Unmarshal(raw, &w); err != nil {
		return state{}, "", "", fmt.Errorf("cloudwatch checkpoint: %w", err)
	}
	if w.Format != CheckpointFormat || w.ScannedTo <= 0 {
		return state{}, "", "", errors.New("cloudwatch checkpoint: not a v1 checkpoint")
	}
	b, err := base64.StdEncoding.DecodeString(w.Seen)
	if err != nil || len(b)%16 != 0 || len(b)/16 > MaxSeen {
		return state{}, "", "", errors.New("cloudwatch checkpoint: malformed seen set")
	}
	st := state{scannedTo: w.ScannedTo, seen: make(map[uint64]int64, len(b)/16)}
	for i := 0; i < len(b); i += 16 {
		st.seen[binary.BigEndian.Uint64(b[i:])] = int64(binary.BigEndian.Uint64(b[i+8:]))
	}
	return st, w.LogGroup, w.Prefix, nil
}

func (r *Reader) encode(st state) []byte {
	keys := slices.Sorted(maps.Keys(st.seen))
	b := make([]byte, 0, 16*len(keys))
	for _, k := range keys {
		b = binary.BigEndian.AppendUint64(b, k)
		b = binary.BigEndian.AppendUint64(b, uint64(st.seen[k]))
	}
	out, _ := json.Marshal(checkpointWire{Format: CheckpointFormat, LogGroup: r.cfg.LogGroup, Prefix: r.cfg.StreamPrefix, ScannedTo: st.scannedTo, Seen: base64.StdEncoding.EncodeToString(b)})
	return out
}

func eventKey(id string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(id))
	return h.Sum64()
}

// ScannedTo is the committed end of the last fully read window.
func (r *Reader) ScannedTo() time.Time {
	if r.st.scannedTo == 0 {
		return time.Time{}
	}
	return time.UnixMilli(r.st.scannedTo)
}

// Poll reads the events of [scanned-to - Overlap, now] not delivered
// before. It changes nothing: Commit adopts the result once its records
// are durable, so a failed commit re-reads the same events.
func (r *Reader) Poll(ctx context.Context, now time.Time) (*Result, error) {
	overlap := r.cfg.Overlap.Milliseconds()
	start, end, token := r.st.scannedTo-overlap, now.UnixMilli(), ""
	if r.st.scannedTo == 0 {
		start = now.Add(-r.cfg.Lookback).UnixMilli()
	}
	if rs := r.st.resume; rs != nil {
		start, end, token = rs.start, rs.end, rs.token
	}
	res := &Result{WindowStart: time.UnixMilli(start), WindowEnd: time.UnixMilli(end)}
	seen := maps.Clone(r.st.seen)
	last := int64(0)
	if end > start {
		for res.Pages < r.cfg.MaxPages {
			out, err := r.api.FilterLogEvents(ctx, FilterInput{LogGroupName: r.cfg.LogGroup, LogStreamNamePrefix: r.cfg.StreamPrefix, StartTime: start, EndTime: end, NextToken: token, Limit: r.cfg.PageEvents})
			if err != nil {
				return nil, err
			}
			res.Pages++
			for _, e := range out.Events {
				k := eventKey(e.EventID)
				if _, dup := seen[k]; dup {
					res.Duplicates++
					continue
				}
				seen[k] = e.Timestamp
				if d := time.Duration(e.IngestionTime-e.Timestamp) * time.Millisecond; d > res.MaxDelay {
					res.MaxDelay = d
				}
				if e.IngestionTime-e.Timestamp > overlap {
					res.BeyondOverlap++
				}
				last = max(last, e.Timestamp)
				res.Events = append(res.Events, Event{ID: e.EventID, Stream: e.LogStreamName, Time: time.UnixMilli(e.Timestamp), Available: time.UnixMilli(e.IngestionTime), Message: []byte(e.Message)})
			}
			if out.NextToken == "" || out.NextToken == token {
				res.Complete = true
				break
			}
			token = out.NextToken
		}
	} else {
		res.Complete = true
	}
	next := state{scannedTo: r.st.scannedTo, seen: seen}
	if res.Complete {
		next.scannedTo = max(end, r.st.scannedTo)
	} else {
		next.resume = &resume{start: start, end: end, token: token}
		if r.st.scannedTo == 0 {
			// The window's start stays the checkpoint until it is read.
			next.scannedTo = start + overlap
		}
		if last > 0 {
			next.scannedTo = max(next.scannedTo, min(last, end))
		}
	}
	// Forget IDs the next window cannot read again.
	floor := next.scannedTo - overlap - time.Minute.Milliseconds()
	if next.resume != nil {
		floor = min(floor, next.resume.start)
	}
	for k, ts := range seen {
		if ts < floor {
			delete(seen, k)
		}
	}
	if len(seen) > MaxSeen {
		res.SeenTruncated = true
		type kv struct {
			k  uint64
			ts int64
		}
		all := make([]kv, 0, len(seen))
		for k, ts := range seen {
			all = append(all, kv{k, ts})
		}
		slices.SortFunc(all, func(a, b kv) int { return cmp.Compare(a.ts, b.ts) })
		for _, e := range all[:len(all)-MaxSeen] {
			delete(seen, e.k)
		}
	}
	res.next = next
	res.Checkpoint = r.encode(next)
	return res, nil
}

// Commit adopts a poll's state after its records (and its checkpoint) are
// durable.
func (r *Reader) Commit(res *Result) { r.st = res.next }
