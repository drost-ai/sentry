package cri

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/sensor/follow"
)

// The fixture is a real e05-conv container log (containerd 2.3.4) of a
// busybox writer: a stdout line, a stderr line, a 40000-byte line the
// runtime split into two P fragments and an F, a line with the bytes
// \377\376, and a last line.
const fixture = "testdata/e05-logger-0.log"

// readAll follows a file to its end with the given line bound.
func readAll(t *testing.T, path string, maxLine int) []follow.Line {
	t.Helper()
	f, err := follow.Open(follow.Options{Path: path, Siblings: Siblings, MaxLine: maxLine, Grace: time.Second}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []follow.Line
	for {
		lines, _, err := f.Read(64)
		if err != nil {
			t.Fatal(err)
		}
		if len(lines) == 0 {
			return out
		}
		out = append(out, lines...)
	}
}

func fragments(t *testing.T, lines []follow.Line) []contract.LogFragment {
	t.Helper()
	var st LineState
	var out []contract.LogFragment
	for _, l := range lines {
		f, err := st.Fragment(l)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, f)
	}
	return out
}

func TestFragmentsKeepTheSourceBytes(t *testing.T) {
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	frags := fragments(t, readAll(t, fixture, contract.MaxLogChunk))
	if len(frags) != 7 {
		t.Fatalf("fragments: %d", len(frags))
	}
	if frags[0].Stream != contract.LogStdout || frags[1].Stream != contract.LogStderr || string(frags[1].Content) != "e05-log-2 hello stderr" {
		t.Fatalf("streams: %+v / %+v", frags[0], frags[1])
	}
	if frags[2].Tag != "P" || frags[3].Tag != "P" || frags[4].Tag != "F" || len(frags[2].Content)+len(frags[3].Content)+len(frags[4].Content) != 40000 {
		t.Fatalf("partial sequence: %s %s %s", frags[2].Tag, frags[3].Tag, frags[4].Tag)
	}
	if !bytes.Equal(frags[5].Content, []byte("e05-log-4 bytes \xff\xfe end")) {
		t.Fatalf("non-UTF-8 content changed: %q", frags[5].Content)
	}
	// Each fragment's digest is of its exact physical line.
	for i, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		sum := sha256.Sum256(line)
		if frags[i].LineSHA256 != hex.EncodeToString(sum[:]) || !frags[i].LastChunk || frags[i].Timestamp == nil {
			t.Fatalf("line %d digest/marks: %+v", i, frags[i].LineSHA256)
		}
	}
}

// A line longer than the follower's bound arrives in chunks; the prefix is
// parsed once, every chunk keeps its bytes, and only the last carries the
// whole line's digest. The line state survives a batch boundary as JSON.
func TestChunkedLinesKeepOneDigest(t *testing.T) {
	lines := readAll(t, fixture, 4096)
	var st LineState
	var content []byte
	var last contract.LogFragment
	for _, l := range lines {
		if l.Start < 124 || l.Start >= 124+16423+1 {
			continue // the first P line only
		}
		data, _ := json.Marshal(st)
		st = LineState{}
		json.Unmarshal(data, &st)
		f, err := st.Fragment(l)
		if err != nil {
			t.Fatal(err)
		}
		if f.Tag != "P" || f.Stream != contract.LogStdout || f.Malformed {
			t.Fatalf("chunk %d lost its line's prefix: %+v", f.ChunkIndex, f.Tag)
		}
		content = append(content, f.Content...)
		last = f
	}
	if len(content) != 16384 || !last.LastChunk || last.LineSHA256 == "" || last.ChunkIndex != 4 {
		t.Fatalf("chunked line: %d bytes, last %+v", len(content), last.ChunkIndex)
	}
}

func TestMalformedLinesAreKeptWhole(t *testing.T) {
	var st LineState
	for _, line := range []string{"not a cri line", "2026-10-29T18:24:18Z stdin F x", "2026-10-29T18:24:18Z stdout X x", "2026-10-29T18:24:18Z stdout Fx"} {
		f, err := st.Fragment(follow.Line{Data: []byte(line), Last: true})
		if err != nil || !f.Malformed || f.Stream != contract.LogUnknown || f.Tag != "" || f.Timestamp != nil || string(f.Content) != line {
			t.Fatalf("%q: %+v %v", line, f, err)
		}
	}
	if _, ok := ParsePrefix([]byte("2026-10-29T18:24:18.1Z stdout F")); !ok {
		t.Fatal("an empty message line did not parse")
	}
}

// The partial sequence becomes one derived record citing its three
// fragments, with the logical message's length and digest; single complete
// lines derive nothing; per-target chains are independent, and an open
// chain survives a batch boundary as JSON.
func TestPartialSequenceDerivesOneRecord(t *testing.T) {
	frags := fragments(t, readAll(t, fixture, contract.MaxLogChunk))
	chains := Chains{}
	var recs []*contract.LogRecord
	for i := range frags {
		for _, target := range []string{"shop", "blog"} {
			r, err := chains.Add(target, &frags[i], fmt.Sprintf("ev1_%s%030d", target[:1], i))
			if err != nil {
				t.Fatal(err)
			}
			if r != nil {
				recs = append(recs, r)
			}
		}
		data, _ := json.Marshal(chains)
		chains = Chains{}
		json.Unmarshal(data, &chains)
	}
	if len(recs) != 2 {
		t.Fatalf("derived records: %d", len(recs))
	}
	want := sha256.Sum256(bytes.Repeat([]byte("a"), 40000))
	r := recs[0]
	if len(r.Fragments) != 3 || r.Length != 40000 || r.SHA256 != hex.EncodeToString(want[:]) || !r.Complete || r.Stream != contract.LogStdout || r.FirstAt.After(r.LastAt) {
		t.Fatalf("logical record: %+v", r)
	}
	if recs[1].Fragments[0][4] != 'b' {
		t.Fatalf("chains are not per target: %v", recs[1].Fragments)
	}
}

func TestSiblingsAndLogPath(t *testing.T) {
	got := Siblings("0.log", []string{"0.log", "0.log.20261029-182500", "0.log.20261029-182400.gz", "0.log.20261029-182500.gz", "0.log.junk", "1.log.20261029-182400", "0.log.tmp"})
	want := []string{"0.log.20261029-182400.gz", "0.log.20261029-182500", "0.log.20261029-182500.gz"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("siblings %v", got)
	}
	root := "/var/log/pods"
	p, err := LogPath(root, "e05-app-a", "e05-logger", "b969f9ee-79af-489c-a2ff-b2b58ce88033", "logger", 0)
	if err != nil || p != filepath.Join(root, "e05-app-a_e05-logger_b969f9ee-79af-489c-a2ff-b2b58ce88033", "logger", "0.log") {
		t.Fatalf("log path %s %v", p, err)
	}
	for _, bad := range [][3]string{{"../etc", "p", "c"}, {"ns", "p/../../x", "c"}, {"ns", "p", "../c"}, {"ns", "..", "c"}, {"NS", "p", "c"}} {
		if _, err := LogPath(root, bad[0], bad[1], "b969f9ee-79af-489c-a2ff-b2b58ce88033", bad[2], 0); err == nil {
			t.Fatalf("log path accepted %v", bad)
		}
	}
}

func FuzzFragment(f *testing.F) {
	raw, err := os.ReadFile(fixture)
	if err != nil {
		f.Fatal(err)
	}
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(line) < 300 {
			f.Add(line)
		}
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		var st LineState
		frag, err := st.Fragment(follow.Line{Data: line, Last: true})
		if err != nil {
			t.Fatal(err)
		}
		if frag.Malformed != (frag.Stream == contract.LogUnknown) || (!frag.Malformed && (frag.Timestamp == nil || frag.Tag == "")) || frag.LineSHA256 == "" {
			t.Fatalf("fragment out of contract: %+v", frag)
		}
		if frag.Malformed && !bytes.Equal(frag.Content, line) {
			t.Fatal("a malformed line was not kept whole")
		}
		p, ok := ParsePrefix(line)
		if ok && !bytes.Equal(line[p.Content:], frag.Content) {
			t.Fatal("parsed content is not the line's suffix")
		}
	})
}
