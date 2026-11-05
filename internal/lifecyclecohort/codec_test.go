package lifecyclecohort

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strings"
	"testing"
)

func sampleSource() Source {
	return Source{Installation: "local-test", Target: "demo-web", Producer: "node-1", Epoch: "0123456789abcdef"}
}
func sampleID(n uint64, phase string) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%d/%s", n, phase)))
	return "dl_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:16]))
}
func sampleMember(n uint64) Member {
	return Member{Sequence: n, Record: []byte(fmt.Sprintf("record-%d\x00\xff", n)), RawID: sampleID(n, "raw"), RawOutcome: []byte("raw original bytes"), DerivedID: sampleID(n, "derived"), DerivedOutcome: []byte("derived original bytes")}
}
func TestExactRoundTripWithSparseMembershipAndOwnedBytes(t *testing.T) {
	source := sampleSource()
	in := []Member{sampleMember(math.MaxUint64), sampleMember(1), sampleMember(9001)}
	want := map[uint64]Member{}
	for _, m := range in {
		m.Record = bytes.Clone(m.Record)
		m.RawOutcome = bytes.Clone(m.RawOutcome)
		m.DerivedOutcome = bytes.Clone(m.DerivedOutcome)
		want[m.Sequence] = m
	}
	id, encoded, refs, err := Encode(source, in)
	if err != nil {
		t.Fatal(err)
	}
	id2, encoded2, _, err := Encode(source, in)
	if err != nil || id2 != id || !bytes.Equal(encoded, encoded2) {
		t.Fatal("not deterministic")
	}
	if in[0].Sequence != math.MaxUint64 {
		t.Fatal("input reordered")
	}
	for i := range in {
		in[i].Record[0] ^= 1
		in[i].RawOutcome[0] ^= 1
		in[i].DerivedOutcome[0] ^= 1
	}
	c, err := Decode(id, encoded)
	if err != nil {
		t.Fatal(err)
	}
	encoded[len(encoded)-1] ^= 1
	if c.Source() != source || c.Len() != len(in) {
		t.Fatal("source/count changed")
	}
	for i, ref := range refs {
		if ref.Slot != uint16(i) {
			t.Fatal("incorrect slot")
		}
		got, err := c.Resolve(ref)
		if err != nil || !reflect.DeepEqual(got, want[ref.Identity.Sequence]) {
			t.Fatalf("changed facts: %+v %v", got, err)
		}
		got.Record[0] ^= 1
		got.RawOutcome[0] ^= 1
		got.DerivedOutcome[0] ^= 1
		again, err := c.Resolve(ref)
		if err != nil || !reflect.DeepEqual(again, want[ref.Identity.Sequence]) {
			t.Fatal("returned bytes alias immutable cohort")
		}
	}
	copied := c.References()
	copied[0].Identity.Target = "other"
	if c.References()[0].Identity.Target != source.Target {
		t.Fatal("reference alias")
	}
	for _, mode := range []string{"cohort", "slot", "sequence", "installation", "target", "producer", "epoch"} {
		t.Run(mode, func(t *testing.T) {
			ref := refs[0]
			switch mode {
			case "cohort":
				ref.CohortID = "lc1_wrong"
			case "slot":
				ref.Slot = math.MaxUint16
			case "sequence":
				ref.Identity.Sequence = 2
			case "installation":
				ref.Identity.Installation = "other"
			case "target":
				ref.Identity.Target = "other"
			case "producer":
				ref.Identity.Producer = "other"
			case "epoch":
				ref.Identity.Epoch = "1111111111111111"
			}
			if _, err := c.Resolve(ref); !errors.Is(err, ErrReference) {
				t.Fatalf("invalid reference accepted: %v", err)
			}
		})
	}
}

// Independent fixture writer deliberately permits invalid shapes, so parser
// refusal is exercised even when the outer content digest is recomputed.
func rawFixture(source Source, members []Member) []byte {
	var b bytes.Buffer
	text := func(s string) { binary.Write(&b, binary.BigEndian, uint16(len(s))); b.WriteString(s) }
	for _, s := range []string{source.Installation, source.Target, source.Producer, source.Epoch} {
		text(s)
	}
	binary.Write(&b, binary.BigEndian, uint16(len(members)))
	for _, m := range members {
		binary.Write(&b, binary.BigEndian, m.Sequence)
		text(m.RawID)
		text(m.DerivedID)
		for _, v := range [][]byte{m.Record, m.RawOutcome, m.DerivedOutcome} {
			binary.Write(&b, binary.BigEndian, uint32(len(v)))
			b.Write(v)
		}
	}
	return b.Bytes()
}
func testFrame(raw []byte) []byte {
	var b bytes.Buffer
	z, _ := flate.NewWriter(&b, flate.BestSpeed)
	z.Write(raw)
	z.Close()
	out := []byte{'D', 'R', 'L', 'C', 0, 0, 1, 1}
	out = binary.BigEndian.AppendUint32(out, uint32(len(raw)))
	return append(out, b.Bytes()...)
}
func TestRejectsMalformedFramesEvenWithMatchingContentDigest(t *testing.T) {
	s := sampleSource()
	one := sampleMember(1)
	two := sampleMember(2)
	invalidSource := s
	invalidSource.Target = "bad/target"
	reused := two
	reused.DerivedID = one.RawID
	empty := one
	empty.RawOutcome = nil
	zero := one
	zero.Sequence = 0
	cases := map[string][]byte{
		"empty": {}, "unknown-version": testFrame(rawFixture(s, []Member{one})),
		"bad-source":               testFrame(rawFixture(invalidSource, []Member{one})),
		"zero-members":             testFrame(rawFixture(s, nil)),
		"duplicate-sequence":       testFrame(rawFixture(s, []Member{one, one})),
		"descending":               testFrame(rawFixture(s, []Member{two, one})),
		"reused-id":                testFrame(rawFixture(s, []Member{one, reused})),
		"empty-fact":               testFrame(rawFixture(s, []Member{empty})),
		"zero-sequence":            testFrame(rawFixture(s, []Member{zero})),
		"trailing-facts":           testFrame(append(rawFixture(s, []Member{one}), 0)),
		"trailing-compressed":      append(testFrame(rawFixture(s, []Member{one})), 1, 2, 3),
		"short-declared-length":    testFrame(rawFixture(s, []Member{one})),
		"oversize-declared-length": testFrame(rawFixture(s, []Member{one})),
		"truncated":                testFrame(rawFixture(s, []Member{one})),
		"expansion-bound":          testFrame(bytes.Repeat([]byte("a"), MaxDecoded+1)),
	}
	cases["unknown-version"][7] = 3
	binary.BigEndian.PutUint32(cases["short-declared-length"][8:12], 1)
	binary.BigEndian.PutUint32(cases["oversize-declared-length"][8:12], MaxDecoded+1)
	binary.BigEndian.PutUint32(cases["expansion-bound"][8:12], MaxDecoded)
	cases["truncated"] = cases["truncated"][:len(cases["truncated"])-2]
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(digest(b), b); !errors.Is(err, ErrInvalid) {
				t.Fatalf("malformed input accepted: %v", err)
			}
		})
	}
	_, b, _, err := Encode(s, []Member{one})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode("lc1_wrong", b); !errors.Is(err, ErrInvalid) {
		t.Fatal("wrong content ID accepted")
	}
}
func TestEncodingBoundsAndRejectsDuplicateLookupIDs(t *testing.T) {
	s := sampleSource()
	m := sampleMember(1)
	huge := m
	huge.Record = make([]byte, MaxDecoded)
	duplicate := sampleMember(2)
	duplicate.RawID = m.DerivedID
	for _, ms := range [][]Member{nil, make([]Member, MaxMembers+1), {m, m}, {m, duplicate}, {huge}} {
		if _, _, _, err := Encode(s, ms); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid constructor input accepted")
		}
	}
	m.Record = bytes.Repeat([]byte("0123456789abcdef"), (MaxDecoded-4096)/16)
	id, b, refs, err := Encode(s, []Member{m})
	if err != nil {
		t.Fatal(err)
	}
	c, err := Decode(id, b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Resolve(refs[0])
	if err != nil || !bytes.Equal(got.Record, m.Record) {
		t.Fatal("large bounded fact changed")
	}
}
func TestFrameReaderLeavesTrailingBytesVisible(t *testing.T) {
	raw := rawFixture(sampleSource(), []Member{sampleMember(1)})
	framed := testFrame(raw)
	r := bytes.NewReader(append(framed[headerSize:], 9, 8, 7))
	z := flate.NewReader(r)
	if _, err := io.Copy(io.Discard, z); err != nil {
		t.Fatal(err)
	}
	z.Close()
	if r.Len() != 3 {
		t.Fatalf("flate consumed trailing bytes: %d", r.Len())
	}
}

func TestPhaseCompactionHasAnExplicitVersionAndDropsExactFields(t *testing.T) {
	s := sampleSource()
	m := sampleMember(1)
	oldID, old, _, err := Encode(s, []Member{m})
	if err != nil || old[7] != 1 {
		t.Fatal("full facts changed version", err)
	}
	partial := m
	partial.RawID = ""
	partial.RawOutcome = nil
	id, b, refs, err := Encode(s, []Member{partial})
	if err != nil || b[7] != 2 {
		t.Fatal("partial facts not versioned", err)
	}
	c, err := Decode(id, b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Resolve(refs[0])
	if err != nil || !reflect.DeepEqual(got, partial) {
		t.Fatal("partial phase changed retained facts", err)
	}
	// Relabelling a partial frame as the old version is not a legacy fallback.
	b[7] = 1
	if _, err := Decode(digest(b), b); !errors.Is(err, ErrInvalid) {
		t.Fatal("v1 accepted absent outcome")
	}
	if _, err := Decode(oldID, old); err != nil {
		t.Fatal("old complete frame no longer reads", err)
	}
	partial.DerivedID = ""
	partial.DerivedOutcome = nil
	id, b, refs, err = Encode(s, []Member{partial})
	if err != nil {
		t.Fatal(err)
	}
	c, err = Decode(id, b)
	if err != nil {
		t.Fatal(err)
	}
	got, err = c.Resolve(refs[0])
	if err != nil || len(got.RawOutcome) != 0 || len(got.DerivedOutcome) != 0 || !bytes.Equal(got.Record, m.Record) {
		t.Fatal("record-only cohort changed facts", err)
	}
	partial.Record = nil
	if _, _, _, err := Encode(s, []Member{partial}); !errors.Is(err, ErrInvalid) {
		t.Fatal("member without a record accepted")
	}
}
