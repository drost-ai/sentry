package follow

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// kubeletSiblings selects kubelet's rotated generations of base
// (base.<timestamp>[.gz]), oldest first by their name's timestamp.
func kubeletSiblings(base string, names []string) []string {
	var out []string
	for _, n := range names {
		if strings.HasPrefix(n, base+".") {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.TrimSuffix(out[i], ".gz"), strings.TrimSuffix(out[j], ".gz")
		if a == b {
			return !strings.HasSuffix(out[i], ".gz")
		}
		return a < b
	})
	return out
}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time          { return c.now }
func (c *clock) Advance(d time.Duration) { c.now = c.now.Add(d) }

func setup(t *testing.T) (string, *clock, Options) {
	t.Helper()
	dir := t.TempDir()
	c := &clock{now: time.Date(2026, 10, 29, 16, 0, 0, 0, time.UTC)}
	return dir, c, Options{Path: filepath.Join(dir, "0.log"), Siblings: kubeletSiblings, Grace: time.Second, Clock: c.Now}
}

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func texts(lines []Line) string {
	var b []string
	for _, l := range lines {
		b = append(b, string(l.Data))
	}
	return strings.Join(b, "|")
}

func readAll(t *testing.T, f *Follower, c *clock) ([]Line, Checkpoint) {
	t.Helper()
	var all []Line
	var cp Checkpoint
	for i := 0; i < 10; i++ {
		lines, p, err := f.Read(100)
		if err != nil {
			t.Fatal(err)
		}
		all, cp = append(all, lines...), p
		c.Advance(600 * time.Millisecond)
	}
	return all, cp
}

func TestResumeAfterCommittedLineOnly(t *testing.T) {
	_, c, opts := setup(t)
	appendTo(t, opts.Path, "one\ntwo\nthree\n")
	f, err := Open(opts, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	lines, cp, _ := f.Read(2)
	if texts(lines) != "one|two" || cp.Offset != 8 || lines[1].Start != 4 || lines[1].End != 8 {
		t.Fatalf("first read %q %+v", texts(lines), cp)
	}
	f.Close()
	appendTo(t, opts.Path, "four\n")
	f, err = Open(opts, &cp, false)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := readAll(t, f, c)
	if texts(got) != "three|four" || got[0].Generation != lines[0].Generation {
		t.Fatalf("resume %q (generation %s vs %s)", texts(got), got[0].Generation, lines[0].Generation)
	}
}

func TestRenameRotationDrainsTheUnreadTail(t *testing.T) {
	dir, c, opts := setup(t)
	appendTo(t, opts.Path, "a1\n")
	f, err := Open(opts, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if lines, _, _ := f.Read(10); texts(lines) != "a1" {
		t.Fatalf("first %q", texts(lines))
	}
	// The writer keeps its descriptor across the rename and writes two
	// more lines into the renamed generation before reopening.
	w, _ := os.OpenFile(opts.Path, os.O_WRONLY|os.O_APPEND, 0o600)
	w.WriteString("a2\n")
	rotated := filepath.Join(dir, "0.log.20261029-160001")
	if err := os.Rename(opts.Path, rotated); err != nil {
		t.Fatal(err)
	}
	appendTo(t, opts.Path, "b1\n")
	w.WriteString("a3\n")
	w.Close()
	got, _ := readAll(t, f, c)
	if texts(got) != "a2|a3|b1" {
		t.Fatalf("after rotation %q", texts(got))
	}
	if got[0].Generation == got[2].Generation || got[0].Inode == got[2].Inode {
		t.Fatal("generations not distinguished")
	}
	_ = rotated
}

func TestRestartRecoversARotatedAndCompressedGeneration(t *testing.T) {
	dir, c, opts := setup(t)
	appendTo(t, opts.Path, "a1\na2\n")
	f, _ := Open(opts, nil, true)
	lines, cp, _ := f.Read(1)
	if texts(lines) != "a1" {
		t.Fatal(texts(lines))
	}
	f.Close()
	// While the follower was down: rotation, then compression of the
	// rotated generation (the plain file deleted), and new live lines.
	rotated := filepath.Join(dir, "0.log.20261029-160001")
	os.Rename(opts.Path, rotated)
	appendTo(t, opts.Path, "b1\n")
	gzipFile(t, rotated)
	f, err := Open(opts, &cp, false)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := readAll(t, f, c)
	if texts(got) != "a2|b1" || !got[0].Compressed || got[0].Generation != lines[0].Generation {
		t.Fatalf("recovered %q compressed=%v", texts(got), got[0].Compressed)
	}
	if gaps := f.Gaps(); len(gaps) != 0 {
		t.Fatalf("unexpected gaps %+v", gaps)
	}
}

func gzipFile(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(data)
	zw.Close()
	if err := os.WriteFile(path+".gz", b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Remove(path)
}

func TestPlainAndCompressedCopiesAreOneGeneration(t *testing.T) {
	dir, c, opts := setup(t)
	appendTo(t, opts.Path, "a1\na2\n")
	f, _ := Open(opts, nil, true)
	_, cp, _ := f.Read(1)
	f.Close()
	rotated := filepath.Join(dir, "0.log.20261029-160001")
	os.Rename(opts.Path, rotated)
	data, _ := os.ReadFile(rotated)
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(data)
	zw.Close()
	os.WriteFile(rotated+".gz", b.Bytes(), 0o600) // mid-compression: both exist
	appendTo(t, opts.Path, "b1\n")
	f, _ = Open(opts, &cp, false)
	got, _ := readAll(t, f, c)
	if texts(got) != "a2|b1" {
		t.Fatalf("duplicated or skipped: %q", texts(got))
	}
}

func TestMissingGenerationIsAGapAndNewerBytesAreRead(t *testing.T) {
	dir, c, opts := setup(t)
	appendTo(t, opts.Path, "a1\na2\n")
	f, _ := Open(opts, nil, true)
	_, cp, _ := f.Read(1)
	f.Close()
	os.Remove(opts.Path)
	c.Advance(time.Second)
	newer := filepath.Join(dir, "0.log.20261029-160005")
	appendTo(t, newer, "b1\n")
	os.Chtimes(newer, c.now, c.now)
	appendTo(t, opts.Path, "c1\n")
	f, err := Open(opts, &cp, false)
	if err != nil {
		t.Fatal(err)
	}
	gaps := f.Gaps()
	if len(gaps) != 1 || gaps[0].Reason != GapUnreadLost {
		t.Fatalf("gaps %+v", gaps)
	}
	got, _ := readAll(t, f, c)
	if texts(got) != "b1|c1" {
		t.Fatalf("after loss %q", texts(got))
	}
}

func TestReusedInodeIsANewGeneration(t *testing.T) {
	_, c, opts := setup(t)
	appendTo(t, opts.Path, "different\ncontent\n")
	fi, _ := os.Stat(opts.Path)
	dev, ino := fileID(fi)
	// A checkpoint for the same device and inode whose first bytes differ:
	// the inode was reused by a new file.
	cp := Checkpoint{Path: opts.Path, Dev: dev, Inode: ino, Offset: 6, PrefixSHA: digest([]byte("old-a\n")), Generation: "lg_old", At: c.now.Add(-time.Hour)}
	f, err := Open(opts, &cp, false)
	if err != nil {
		t.Fatal(err)
	}
	if gaps := f.Gaps(); len(gaps) != 1 || gaps[0].Reason != GapUnreadLost {
		t.Fatalf("gaps %+v", gaps)
	}
	got, _ := readAll(t, f, c)
	if texts(got) != "different|content" {
		t.Fatalf("new generation read %q", texts(got))
	}
}

func TestCopyTruncateIsAGap(t *testing.T) {
	_, c, opts := setup(t)
	appendTo(t, opts.Path, "a1\na2\n")
	f, _ := Open(opts, nil, true)
	f.Read(10)
	if err := os.Truncate(opts.Path, 0); err != nil {
		t.Fatal(err)
	}
	appendTo(t, opts.Path, "b1\n")
	got, _ := readAll(t, f, c)
	gaps := f.Gaps()
	if len(gaps) != 1 || gaps[0].Reason != GapTruncated || texts(got) != "b1" {
		t.Fatalf("truncation: %q %+v", texts(got), gaps)
	}
}

func TestLongLinesAreChunkedNotTruncated(t *testing.T) {
	_, c, opts := setup(t)
	opts.MaxLine = 64 << 10
	long := strings.Repeat("x", 150<<10)
	appendTo(t, opts.Path, long+"\nshort\n")
	f, _ := Open(opts, nil, true)
	got, _ := readAll(t, f, c)
	if len(got) != 4 || got[0].Chunk != 0 || got[2].Chunk != 2 || !got[2].Last || got[1].Last || string(got[3].Data) != "short" {
		t.Fatalf("chunks %d", len(got))
	}
	var whole []byte
	for _, l := range got[:3] {
		whole = append(whole, l.Data...)
	}
	if string(whole) != long || got[2].End != int64(len(long)+1) {
		t.Fatal("chunks do not reassemble the line")
	}
}

func TestUnterminatedFinalLineOfARotatedGeneration(t *testing.T) {
	dir, c, opts := setup(t)
	appendTo(t, opts.Path, "a1\npartial")
	f, _ := Open(opts, nil, true)
	if lines, _, _ := f.Read(10); texts(lines) != "a1" {
		t.Fatal("first read")
	}
	os.Rename(opts.Path, filepath.Join(dir, "0.log.20261029-160001"))
	appendTo(t, opts.Path, "b1\n")
	got, _ := readAll(t, f, c)
	if texts(got) != "partial|b1" || !got[0].Unterminated || !got[0].Last {
		t.Fatalf("unterminated %q %+v", texts(got), got)
	}
}

func TestTwoRotationsDuringADrainSkipNothing(t *testing.T) {
	dir, c, opts := setup(t)
	appendTo(t, opts.Path, "a1\n")
	f, _ := Open(opts, nil, true)
	f.Read(10)
	appendTo(t, opts.Path, "a2\n")
	os.Rename(opts.Path, filepath.Join(dir, "0.log.20261029-160001"))
	appendTo(t, opts.Path, "b1\n")
	os.Rename(opts.Path, filepath.Join(dir, "0.log.20261029-160002"))
	appendTo(t, opts.Path, "c1\n")
	got, _ := readAll(t, f, c)
	if texts(got) != "a2|b1|c1" {
		t.Fatalf("after two rotations %q", texts(got))
	}
}

// Found live (KS-15 burst, 2026-10-29): the slots to read after a rotated
// generation were fixed when it ended, so a rotation while they drained
// renamed the file the queue called "live" and the follower opened the
// newer live file, skipping a whole generation without a gap.
func TestRotationWhileDrainingRotatedSlotsSkipsNothing(t *testing.T) {
	dir, c, opts := setup(t)
	appendTo(t, opts.Path, "a1\n")
	f, _ := Open(opts, nil, true)
	f.Read(10)
	appendTo(t, opts.Path, "a2\n")
	os.Rename(opts.Path, filepath.Join(dir, "0.log.20261029-160001"))
	appendTo(t, opts.Path, "b1\n")
	os.Rename(opts.Path, filepath.Join(dir, "0.log.20261029-160002"))
	appendTo(t, opts.Path, "c1\n")
	var got []Line
	lines, _, _ := f.Read(1) // a2, still in the first generation
	got = append(got, lines...)
	c.Advance(2 * time.Second)
	lines, _, _ = f.Read(1) // b1: the queue is now the second slot, then live
	got = append(got, lines...)
	// The live file rotates while the queued slot is being drained.
	os.Rename(opts.Path, filepath.Join(dir, "0.log.20261029-160003"))
	appendTo(t, opts.Path, "d1\n")
	more, _ := readAll(t, f, c)
	got = append(got, more...)
	if texts(got) != "a2|b1|c1|d1" {
		t.Fatalf("rotation during a drain: %q", texts(got))
	}
	if g := f.Gaps(); len(g) != 0 {
		t.Fatalf("no loss, yet gaps %+v", g)
	}
}

// A live file opened from the queue that rotated again before it was
// opened is not read ahead of the generation renamed in between.
func TestLiveFileReopenedAfterARotationRace(t *testing.T) {
	dir, c, opts := setup(t)
	appendTo(t, opts.Path, "a1\n")
	f, _ := Open(opts, nil, true)
	f.Read(10)
	os.Rename(opts.Path, filepath.Join(dir, "0.log.20261029-160001"))
	appendTo(t, opts.Path, "b1\n")
	c.Advance(2 * time.Second)
	// done() queues [live]; the live file rotates before it is opened.
	if !f.done() {
		t.Fatal("the first generation was rotated away")
	}
	os.Rename(opts.Path, filepath.Join(dir, "0.log.20261029-160002"))
	appendTo(t, opts.Path, "c1\n")
	prev := f.cur
	if err := f.openNext(); err != nil {
		t.Fatal(err)
	}
	prev.fh.Close()
	got, _ := readAll(t, f, c)
	if texts(got) != "b1|c1" {
		t.Fatalf("after the race %q", texts(got))
	}
}

// A generation removed (rotated out) before the follower moved past it is
// stated as a possible loss, and the generations rotated after it are
// still read in order.
func TestPrunedGenerationIsAGapAndItsSuccessorsAreRead(t *testing.T) {
	dir, c, opts := setup(t)
	appendTo(t, opts.Path, "a1\n")
	f, _ := Open(opts, nil, true)
	f.Read(10)
	appendTo(t, opts.Path, "a2\n")
	os.Rename(opts.Path, filepath.Join(dir, "0.log.20261029-160001"))
	time.Sleep(5 * time.Millisecond)
	appendTo(t, opts.Path, "b1\n")
	os.Rename(opts.Path, filepath.Join(dir, "0.log.20261029-160002"))
	appendTo(t, opts.Path, "c1\n")
	lines, _, _ := f.Read(1) // a2 through the open descriptor
	os.Remove(filepath.Join(dir, "0.log.20261029-160001"))
	more, _ := readAll(t, f, c)
	if got := texts(append(lines, more...)); got != "a2|b1|c1" {
		t.Fatalf("after pruning %q", got)
	}
	gaps := f.Gaps()
	if len(gaps) != 1 || gaps[0].Reason != GapUnreadLost {
		t.Fatalf("pruned generation gaps %+v", gaps)
	}
}

// Drained is true only at the end of the live file: not mid-file, not with
// a rotated generation still to read, not while a read returns nothing in
// the grace period between generations.
func TestDrainedOnlyAtTheEndOfTheLiveFile(t *testing.T) {
	dir, c, opts := setup(t)
	appendTo(t, opts.Path, "a1\na2\n")
	f, _ := Open(opts, nil, true)
	if f.Drained() {
		t.Fatal("drained before reading")
	}
	f.Read(1)
	if f.Drained() {
		t.Fatal("drained mid-file")
	}
	f.Read(10)
	if !f.Drained() {
		t.Fatal("not drained at the end of the live file")
	}
	appendTo(t, opts.Path, "a3\n")
	os.Rename(opts.Path, filepath.Join(dir, "0.log.20261029-160001"))
	appendTo(t, opts.Path, "b1\n")
	if f.Drained() {
		t.Fatal("drained with unread bytes and a rotation")
	}
	lines, _, _ := f.Read(10) // a3; the rotation waits for the grace period
	if len(lines) != 1 || f.Drained() {
		t.Fatalf("after a3: %q drained=%v", texts(lines), f.Drained())
	}
	if lines, _, _ = f.Read(10); len(lines) != 0 || f.Drained() {
		t.Fatalf("within the grace period: %q drained=%v", texts(lines), f.Drained())
	}
	c.Advance(2 * time.Second)
	lines, _, _ = f.Read(10)
	if texts(lines) != "b1" || !f.Drained() {
		t.Fatalf("after the grace period: %q drained=%v", texts(lines), f.Drained())
	}
}
