// Package follow reads an append-only, rotated text file line by line with
// exact positions and checkpoints (docs/e05-sensor-contract.md section 8):
// Tetragon's export file, CRI container logs and the API server audit log.
//
// Rotation order comes from the rotator's file names (kubelet:
// 0.log.<timestamp>[.gz]; lumberjack: name-<timestamp>.log[.gz]), supplied
// by the caller's Siblings function oldest first. A plain rotated file and
// its compressed copy are one generation slot. A generation's identity is
// fixed when its first line is read (device, inode and that line), so a
// reused inode is a new generation. A checkpoint names the generation, the
// offset after the last committed line and a digest of the generation's
// first bytes (its identity check on resume, also inside a compressed
// copy). The follower:
//
//   - drains a renamed generation to its end (with a grace period for a
//     writer that has not reopened yet), returning an unterminated final
//     line, then reads every newer slot in order before the live file;
//   - after a restart, finds the checkpointed generation (plain or
//     compressed), continues after the committed offset and then reads the
//     newer slots from their start;
//   - reports truncation, a missing checkpointed generation and unreadable
//     generations as gaps, never as silent loss, and never rereads
//     committed bytes.
//
// The caller commits records and the checkpoint together (one local
// transaction), so a crash replays at most uncommitted lines.
package follow

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// PrefixBytes is how much of a generation's start the resume check
// digests.
const PrefixBytes = 4096

// Checkpoint is the durable position: the generation and the offset after
// the last committed line. PrefixSHA digests the generation's first
// min(Offset, PrefixBytes) bytes.
type Checkpoint struct {
	Path       string    `json:"path"`
	Dev        uint64    `json:"dev"`
	Inode      uint64    `json:"inode"`
	Offset     int64     `json:"offset"`
	PrefixSHA  string    `json:"prefix_sha256"`
	Generation string    `json:"generation"`
	At         time.Time `json:"at"`
}

// Gap reasons a follower establishes.
const (
	GapTruncated   = "log_truncated"
	GapUnreadLost  = "log_unread_generation_lost"
	GapDeleted     = "log_deleted"
	GapUnavailable = "source_unavailable"
	GapUnreadable  = "parser_loss"
)

// Gap is a loss or uncertainty the follower established.
type Gap struct {
	Reason string
	Detail string
	At     time.Time
}

// Line is one line (or a chunk of a long line) with its exact position.
type Line struct {
	Data       []byte
	Generation string
	Path       string
	Dev, Inode uint64
	Compressed bool
	Start, End int64 // byte range within the generation (End after the newline)
	// Chunk is the index of this piece of a line longer than MaxLine;
	// Last marks the line's final piece. Unterminated marks the final line
	// of a finished generation that had no newline.
	Chunk        int
	Last         bool
	Unterminated bool
}

// Options configure a follower.
type Options struct {
	// Path is the live file (for example /var/log/pods/.../0.log).
	Path string
	// Siblings returns the rotated generations of the live file base among
	// the directory's names, oldest first, including compressed copies
	// (name + ".gz"); nil means none are recovered.
	Siblings func(base string, names []string) []string
	// MaxLine bounds a returned line; longer lines are returned in chunks.
	MaxLine int
	// Grace is how long a renamed generation is kept open after its last
	// byte for a writer that has not reopened yet.
	Grace time.Duration
	Clock func() time.Time
	// WaitForRotatedWriter extends the rename grace to plain generations
	// first opened after rotation. Kubelet renames before asking the runtime
	// to reopen stdout, so an already-rotated file may still gain bytes.
	WaitForRotatedWriter bool
	// LiveOnly requires a regular file and, when starting at its end,
	// discards the rest of a line already in progress at open.
	LiveOnly bool
}

type gen struct {
	path       string
	slot       string
	dev, inode uint64
	fh         *os.File
	r          *bufio.Reader
	offset     int64
	prefix     []byte
	compressed bool
	id         string
	lastByte   time.Time
	finished   bool // a rotated generation: read to its end and move on
}

// Follower follows one file. It is not safe for concurrent use.
type Follower struct {
	opts     Options
	cur      *gen
	queue    []string // slots to read after the current generation
	anchor   *gen     // the generation the queue follows
	gaps     []Gap
	pending  []byte // bytes of a line not yet returned
	chunk    int
	skipTail bool
}

func fileID(fi os.FileInfo) (uint64, uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Dev), uint64(st.Ino)
	}
	return 0, 0
}

// GenerationID derives a generation's identity from its device, inode and
// first line.
func GenerationID(dev, inode uint64, firstLine []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d:%d:", dev, inode)
	h.Write(firstLine)
	return "lg_" + hex.EncodeToString(h.Sum(nil)[:16])
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Open starts following. With a checkpoint it resumes exactly after the
// committed line, recovering rotated generations. Without one it starts at
// the live file's start (fromStart) or its current end.
func Open(opts Options, cp *Checkpoint, fromStart bool) (*Follower, error) {
	if opts.MaxLine <= 0 {
		opts.MaxLine = 64 << 10
	}
	if opts.Grace <= 0 {
		opts.Grace = time.Second
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	f := &Follower{opts: opts}
	if cp != nil {
		return f, f.resume(*cp)
	}
	g, err := openFileMode(opts.Path, opts.LiveOnly)
	if err != nil {
		return nil, err
	}
	if !fromStart {
		if opts.LiveOnly && g.compressed {
			g.fh.Close()
			return nil, errors.New("cannot start at the live end of a compressed source")
		}
		fi, err := g.fh.Stat()
		if err == nil && opts.LiveOnly && fi.Size() > 0 {
			var last [1]byte
			_, err = g.fh.ReadAt(last[:], fi.Size()-1)
			f.skipTail = err == nil && last[0] != '\n'
			if f.skipTail {
				f.gaps = append(f.gaps, Gap{Reason: GapUnreadLost, At: opts.Clock(), Detail: "line already in progress when observation began"})
			}
		}
		if err == nil {
			err = g.seek(fi.Size())
		}
		if err != nil {
			g.fh.Close()
			return nil, err
		}
	}
	g.lastByte = opts.Clock()
	f.cur = g
	return f, nil
}

func openFile(path string) (*gen, error) {
	return openFileMode(path, false)
}

func openFileMode(path string, liveOnly bool) (*gen, error) {
	flags := os.O_RDONLY
	if liveOnly {
		flags |= syscall.O_NONBLOCK
	}
	fh, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, err
	}
	fi, err := fh.Stat()
	if err != nil {
		fh.Close()
		return nil, err
	}
	if liveOnly && !fi.Mode().IsRegular() {
		fh.Close()
		return nil, errors.New("observed source is not a regular file")
	}
	g := &gen{path: path, slot: strings.TrimSuffix(filepath.Base(path), ".gz"), fh: fh, r: bufio.NewReaderSize(fh, 256<<10)}
	g.dev, g.inode = fileID(fi)
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(bufio.NewReader(fh))
		if err != nil {
			fh.Close()
			return nil, fmt.Errorf("compressed generation %s: %w", filepath.Base(path), err)
		}
		g.compressed = true
		g.r = bufio.NewReaderSize(zr, 256<<10)
	}
	return g, nil
}

// seek positions a freshly opened generation at offset, recording its
// prefix and identity; io.ErrUnexpectedEOF means it is shorter.
func (g *gen) seek(offset int64) error {
	n := min(offset, PrefixBytes)
	g.prefix = make([]byte, n)
	if _, err := io.ReadFull(g.r, g.prefix); err != nil {
		return io.ErrUnexpectedEOF
	}
	if g.compressed {
		if _, err := io.CopyN(io.Discard, g.r, offset-n); err != nil {
			return io.ErrUnexpectedEOF
		}
	} else {
		fi, err := g.fh.Stat()
		if err != nil {
			return err
		}
		if fi.Size() < offset {
			return io.ErrUnexpectedEOF
		}
		if _, err := g.fh.Seek(offset, io.SeekStart); err != nil {
			return err
		}
		g.r.Reset(g.fh)
	}
	g.offset = offset
	if offset > 0 {
		first := g.prefix
		if i := bytes.IndexByte(first, '\n'); i >= 0 {
			first = first[:i]
		}
		g.id = GenerationID(g.dev, g.inode, first)
	}
	return nil
}

// slots returns the rotated generation slots, oldest first: each slot's
// files, the plain one first.
func (f *Follower) slots() [][]string {
	if f.opts.Siblings == nil {
		return nil
	}
	dir, base := filepath.Dir(f.opts.Path), filepath.Base(f.opts.Path)
	entries, _ := os.ReadDir(dir)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.Type().IsRegular() && e.Name() != base {
			names = append(names, e.Name())
		}
	}
	var order []string
	bySlot := map[string][]string{}
	for _, n := range f.opts.Siblings(base, names) {
		slot := strings.TrimSuffix(n, ".gz")
		if _, ok := bySlot[slot]; !ok {
			order = append(order, slot)
		}
		p := filepath.Join(dir, n)
		if strings.HasSuffix(n, ".gz") {
			bySlot[slot] = append(bySlot[slot], p)
		} else {
			bySlot[slot] = append([]string{p}, bySlot[slot]...)
		}
	}
	out := make([][]string, 0, len(order))
	for _, s := range order {
		out = append(out, bySlot[s])
	}
	return out
}

// matches reports whether path holds the checkpointed generation: the
// same device and inode for a plain file (a compressed copy has its own),
// and the same first committed bytes.
func matches(path string, cp Checkpoint) bool {
	g, err := openFile(path)
	if err != nil {
		return false
	}
	defer g.fh.Close()
	if !g.compressed && (g.dev != cp.Dev || g.inode != cp.Inode) {
		return false
	}
	buf := make([]byte, min(cp.Offset, PrefixBytes))
	if _, err := io.ReadFull(g.r, buf); err != nil {
		return false
	}
	return digest(buf) == cp.PrefixSHA
}

func (f *Follower) resume(cp Checkpoint) error {
	slots := append(f.slots(), []string{f.opts.Path})
	for i, files := range slots {
		for _, p := range files {
			if !matches(p, cp) {
				continue
			}
			f.queue = nil
			for _, later := range slots[i+1:] {
				f.queue = append(f.queue, later[0])
			}
			if err := f.open(p, cp.Offset, len(f.queue) > 0); err != nil {
				return err
			}
			if cp.Generation != "" {
				f.cur.id = cp.Generation
			}
			return nil
		}
	}
	// The committed generation is gone: what followed the committed
	// offset in it is lost. Rotated slots newer than the checkpoint hold
	// bytes never read; they are read from their start.
	f.gaps = append(f.gaps, Gap{Reason: GapUnreadLost, At: f.opts.Clock(),
		Detail: fmt.Sprintf("generation %s (inode %d) was not found after offset %d", cp.Generation, cp.Inode, cp.Offset)})
	f.queue = nil
	for _, files := range slots[:len(slots)-1] {
		if fi, err := os.Stat(files[0]); err == nil && fi.ModTime().After(cp.At) {
			f.queue = append(f.queue, files[0])
		}
	}
	f.queue = append(f.queue, f.opts.Path)
	return f.openNext()
}

// open opens path as the current generation at offset.
func (f *Follower) open(path string, offset int64, finished bool) error {
	g, err := openFileMode(path, f.opts.LiveOnly)
	if err != nil {
		return err
	}
	if offset > 0 {
		if err := g.seek(offset); err != nil {
			g.fh.Close()
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				return err
			}
			f.gaps = append(f.gaps, Gap{Reason: GapTruncated, At: f.opts.Clock(), Detail: fmt.Sprintf("%s is shorter than the committed offset %d", filepath.Base(path), offset)})
			if g, err = openFileMode(path, f.opts.LiveOnly); err != nil {
				return err
			}
		}
	}
	g.finished = finished
	g.lastByte = f.opts.Clock()
	f.cur, f.pending, f.chunk, f.skipTail = g, nil, 0, false
	return nil
}

// openNext opens the next queued slot from its start; a slot that cannot
// be opened is a gap. The live file is opened last and checked once open:
// a generation rotated after the queue was found is read first.
func (f *Follower) openNext() error {
	for len(f.queue) > 0 {
		path := f.queue[0]
		f.queue = f.queue[1:]
		err := f.open(path, 0, len(f.queue) > 0)
		if err == nil {
			if path == f.opts.Path && f.anchor != nil && f.anchor != f.cur {
				var later []string
				for _, p := range f.successors(f.anchor, false) {
					if fi, err := os.Stat(p); err == nil {
						if d, in := fileID(fi); d == f.cur.dev && in == f.cur.inode {
							continue
						}
					}
					later = append(later, p)
				}
				if len(later) > 0 {
					f.cur.fh.Close()
					f.queue = append(later, f.opts.Path)
					continue
				}
			}
			return nil
		}
		if errors.Is(err, os.ErrNotExist) {
			if gz := path + ".gz"; !strings.HasSuffix(path, ".gz") {
				// Compressed since it was listed: read the copy.
				if f.open(gz, 0, len(f.queue) > 0) == nil {
					return nil
				}
			}
		}
		reason := GapDeleted
		switch {
		case errors.Is(err, os.ErrNotExist) && path == f.opts.Path:
			reason = GapUnavailable
		case !errors.Is(err, os.ErrNotExist):
			reason = GapUnreadable
		}
		f.gaps = append(f.gaps, Gap{Reason: reason, At: f.opts.Clock(), Detail: fmt.Sprintf("generation %s could not be read: %v", filepath.Base(path), err)})
	}
	return os.ErrNotExist
}

// Drained reports whether everything written so far has been returned:
// the current generation is the live file (not rotated away), at its end,
// with no rotated generation queued and no partial line pending. A read
// that returned nothing does not mean this: it may be waiting out the
// grace period between generations.
func (f *Follower) Drained() bool {
	g := f.cur
	if g == nil || g.finished || g.compressed || len(f.queue) > 0 || len(f.pending) > 0 {
		return false
	}
	fi, err := os.Stat(f.opts.Path)
	if err != nil {
		return false
	}
	dev, inode := fileID(fi)
	return dev == g.dev && inode == g.inode && fi.Size() <= g.offset
}

// Checkpoint is the position after the last returned line.
func (f *Follower) Checkpoint() Checkpoint {
	g := f.cur
	n := min(g.offset, int64(len(g.prefix)))
	return Checkpoint{Path: g.path, Dev: g.dev, Inode: g.inode, Offset: g.offset, PrefixSHA: digest(g.prefix[:n]), Generation: g.id, At: f.opts.Clock()}
}

// Gaps returns and clears the gaps established since the last call.
func (f *Follower) Gaps() []Gap {
	g := f.gaps
	f.gaps = nil
	return g
}

// Close releases the open generation.
func (f *Follower) Close() error {
	if f.cur != nil {
		return f.cur.fh.Close()
	}
	return nil
}

// Read returns up to max lines available now and the checkpoint to commit
// with them (the position after the last returned line). It moves through
// rotated generations and never blocks.
func (f *Follower) Read(max int) ([]Line, Checkpoint, error) {
	var out []Line
	for len(out) < max {
		line, ok, err := f.next()
		if err != nil {
			return out, f.Checkpoint(), err
		}
		if ok {
			out = append(out, line)
			continue
		}
		if !f.done() {
			break
		}
		if len(f.pending) > 0 {
			out = append(out, f.emit(len(f.pending), false, true))
			continue
		}
		prev := f.cur
		if f.openNext() != nil {
			// Nothing newer exists (the live file was deleted with its
			// container): stay on the drained generation.
			f.cur = prev
			prev.finished = false
			break
		}
		prev.fh.Close()
	}
	return out, f.Checkpoint(), nil
}

// next reads one line or chunk; ok is false at the generation's current
// end (an unterminated tail stays pending).
func (f *Follower) next() (Line, bool, error) {
	g := f.cur
	for f.skipTail {
		frag, err := g.r.ReadSlice('\n')
		g.offset += int64(len(frag))
		if len(frag) > 0 {
			g.lastByte = f.opts.Clock()
		}
		switch err {
		case nil:
			f.skipTail = false
		case bufio.ErrBufferFull:
		case io.EOF:
			return Line{}, false, nil
		default:
			return Line{}, false, err
		}
	}
	for {
		if i := bytes.IndexByte(f.pending, '\n'); i >= 0 {
			if i+1 > f.opts.MaxLine {
				return f.emit(f.opts.MaxLine, false, false), true, nil
			}
			return f.emit(i+1, true, false), true, nil
		}
		if len(f.pending) >= f.opts.MaxLine {
			return f.emit(f.opts.MaxLine, false, false), true, nil
		}
		frag, err := g.r.ReadSlice('\n')
		if len(frag) > 0 {
			g.lastByte = f.opts.Clock()
			f.pending = append(f.pending, frag...)
		}
		switch {
		case err == nil, errors.Is(err, bufio.ErrBufferFull):
		case errors.Is(err, io.EOF):
			if bytes.IndexByte(f.pending, '\n') < 0 && len(f.pending) < f.opts.MaxLine {
				return Line{}, false, nil
			}
		default:
			return Line{}, false, err
		}
	}
}

// emit returns the first n pending bytes as a line or chunk and advances
// the offset; complete means they end with the line's newline.
func (f *Follower) emit(n int, complete, unterminated bool) Line {
	g := f.cur
	data := f.pending[:n]
	start := g.offset
	g.offset += int64(n)
	if room := PrefixBytes - len(g.prefix); room > 0 {
		g.prefix = append(g.prefix, data[:min(n, room)]...)
	}
	text := data
	if complete {
		text = bytes.TrimSuffix(text, []byte("\n"))
	}
	if g.id == "" {
		g.id = GenerationID(g.dev, g.inode, text)
	}
	l := Line{Data: append([]byte(nil), text...), Generation: g.id, Path: g.path, Dev: g.dev, Inode: g.inode, Compressed: g.compressed,
		Start: start, End: g.offset, Chunk: f.chunk, Last: complete || unterminated, Unterminated: unterminated}
	f.pending = append(f.pending[:0], f.pending[n:]...)
	if l.Last {
		f.chunk = 0
	} else {
		f.chunk++
	}
	return l
}

// done reports whether the current generation is finished: a rotated
// generation at its end, or a live file the path no longer names (after
// the grace period, so a writer that has not reopened yet is drained).
// The generations rotated after it are found now, not when an earlier
// generation ended, so rotations during a drain are never skipped. A live
// file truncated in place restarts at its start with a gap.
func (f *Follower) done() bool {
	g := f.cur
	if !g.finished {
		fi, err := os.Stat(f.opts.Path)
		if err != nil {
			return false
		}
		dev, inode := fileID(fi)
		if dev == g.dev && inode == g.inode && !g.compressed {
			if fi.Size() < g.offset {
				// Truncated in place (copytruncate): bytes written after our
				// last read and before the truncation are unknown.
				f.gaps = append(f.gaps, Gap{Reason: GapTruncated, At: f.opts.Clock(), Detail: fmt.Sprintf("%s shrank below offset %d", filepath.Base(f.opts.Path), g.offset)})
				g.fh.Close()
				if err := f.open(f.opts.Path, 0, false); err != nil {
					f.cur = g
				}
			}
			return false
		}
	}
	if (!g.finished || f.opts.WaitForRotatedWriter && !g.compressed) && f.opts.Clock().Sub(g.lastByte) < f.opts.Grace {
		return false
	}
	f.anchor = g
	f.queue = append(f.successors(g, true), f.opts.Path)
	return true
}

// successors returns the rotated generations newer than g, oldest first
// (each slot's preferred file). g is found among the rotated slots by its
// inode, by its first bytes in a compressed copy, or by its slot name. A
// generation already removed (rotated out by the rotator's file limit)
// cannot anchor the order: generations rotated after it may have been
// removed unread too, which is stated as a gap when report is set, and the
// remaining ones are ordered by modification time against its own.
func (f *Follower) successors(g *gen, report bool) []string {
	slots := f.slots()
	mark := Checkpoint{Dev: g.dev, Inode: g.inode, Offset: int64(len(g.prefix)), PrefixSHA: digest(g.prefix)}
	idx := -1
	for i, files := range slots {
		for _, p := range files {
			if pfi, err := os.Stat(p); err == nil {
				if d, in := fileID(pfi); d == g.dev && in == g.inode {
					idx = i
				}
			}
			if idx != i && strings.HasSuffix(p, ".gz") && !g.compressed && len(g.prefix) > 0 && matches(p, mark) {
				idx = i
			}
		}
	}
	var out []string
	if idx >= 0 {
		for _, files := range slots[idx+1:] {
			out = append(out, files[0])
		}
		return out
	}
	if report {
		f.gaps = append(f.gaps, Gap{Reason: GapUnreadLost, At: f.opts.Clock(),
			Detail: fmt.Sprintf("generation %s was removed before the follower moved past it; generations rotated after it may have been removed unread", g.id)})
	}
	var gm time.Time
	if fi, err := g.fh.Stat(); err == nil {
		gm = fi.ModTime()
	}
	for _, files := range slots {
		fi, err := os.Stat(files[0])
		if err != nil {
			continue
		}
		if d, in := fileID(fi); d == g.dev && in == g.inode {
			continue
		}
		if !fi.ModTime().Before(gm) {
			out = append(out, files[0])
		}
	}
	return out
}
