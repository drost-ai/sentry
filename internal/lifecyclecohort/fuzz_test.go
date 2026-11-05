package lifecyclecohort

import (
	"bytes"
	"reflect"
	"testing"
)

func FuzzDecode(f *testing.F) {
	_, valid, _, _ := Encode(sampleSource(), []Member{sampleMember(1), sampleMember(99)})
	f.Add(valid)
	partial := sampleMember(1)
	partial.RawID = ""
	partial.RawOutcome = nil
	_, partialFrame, _, _ := Encode(sampleSource(), []Member{partial})
	f.Add(partialFrame)
	f.Add([]byte("invalid"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxEncoded+1 {
			return
		}
		c, err := Decode(digest(b), b)
		if err != nil {
			return
		}
		if c.Len() < 1 || c.Len() > MaxMembers {
			t.Fatal("unbounded members")
		}
		var ms []Member
		for _, r := range c.References() {
			m, err := c.Resolve(r)
			if err != nil {
				t.Fatal(err)
			}
			ms = append(ms, m)
		}
		id, encoded, refs, err := Encode(c.Source(), ms)
		if err != nil {
			t.Fatal(err)
		}
		other, err := Decode(id, encoded)
		if err != nil {
			t.Fatal(err)
		}
		for i, r := range refs {
			m, err := other.Resolve(r)
			if err != nil || !reflect.DeepEqual(m, ms[i]) {
				t.Fatal("roundtrip changed facts")
			}
		}
	})
}
func FuzzExactFacts(f *testing.F) {
	f.Add([]byte("same facts, independent ownership"), uint64(1))
	f.Add([]byte{0, 255, 254}, ^uint64(0))
	f.Fuzz(func(t *testing.T, b []byte, seq uint64) {
		if len(b) > 32000 || seq == 0 {
			return
		}
		if len(b) == 0 {
			b = []byte{0}
		}
		m := sampleMember(seq)
		m.Record = b
		m.RawOutcome = append([]byte{1}, b...)
		m.DerivedOutcome = append([]byte{2}, b...)
		id, encoded, refs, err := Encode(sampleSource(), []Member{m})
		if err != nil {
			t.Fatal(err)
		}
		c, err := Decode(id, encoded)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.Resolve(refs[0])
		if err != nil || !reflect.DeepEqual(got, m) {
			t.Fatal("facts changed")
		}
		got.Record[0] ^= 1
		again, _ := c.Resolve(refs[0])
		if !bytes.Equal(again.Record, b) {
			t.Fatal("mutable alias")
		}
	})
}
