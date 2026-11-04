package features

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestPreparedBodyIsBoundedAndDoesNotKeepInput(t *testing.T) {
	data := []byte(strings.Repeat("' OR 1=1 -- ;cmd <script> ../a &", 4096))[:BodyInspectBytes]
	p := analyzeBody(data)
	if !p.matches(data) || !reflect.DeepEqual(p.shape, Shape(string(data))) {
		t.Fatal("prepared analysis mismatch")
	}
	if len(p.fragments) > maxFragments {
		t.Fatal("fragment count unbounded")
	}
	for _, f := range p.fragments {
		if len(f.value) > maxFragmentBytes || f.offset < 0 || f.offset+len(f.value) > len(data) || f.value != string(data[f.offset:f.offset+len(f.value)]) {
			t.Fatal("fragment not bounded to original bytes")
		}
	}
	original := append([]byte(nil), data...)
	for i := range data {
		data[i] = 'x'
	}
	if p.matches(data) || !p.matches(original) {
		t.Fatal("preparation did not bind its original prefix")
	}
	for _, f := range p.fragments {
		if f.value != string(original[f.offset:f.offset+len(f.value)]) {
			t.Fatal("preparation retained mutable input")
		}
	}
	if p.matches(original[:len(original)-1]) {
		t.Fatal("shorter prefix accepted")
	}
}

func BenchmarkBodyAnalysisBeforeWriter(b *testing.B) {
	data := bytes.Repeat([]byte("ordinary uploaded payload "), 160)
	prepared := analyzeBody(data)
	b.Run("derive", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = analyzeBody(data)
		}
	})
	b.Run("revalidate", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !prepared.matches(data) {
				b.Fatal("changed")
			}
		}
	})
}

func TestBodyScanKeepsFlagsWhenNoFragmentIsPublishable(t *testing.T) {
	for _, data := range [][]byte{nil, []byte(";"), []byte("<a"), []byte("../"), []byte("/*"), []byte("%FF"), []byte("ab;cd ab;cd ../path"), []byte("\xffUNION SELECT \x00"), []byte("ſleep(1) benchmarK(2) javaſcript:foo"), bytes.Repeat([]byte(";id "), 256)} {
		got := analyzeBody(data)
		if !reflect.DeepEqual(got.shape, Shape(string(data))) {
			t.Fatalf("changed shape for %q: %+v", data, got.shape)
		}
	}
	got := analyzeBody([]byte("ab;cd ab;cd ../path"))
	want := []bodyFragment{{trait: "shell_metacharacters", value: "b;cd", offset: 1}, {trait: "path_traversal", value: "../path", offset: 12}}
	if !reflect.DeepEqual(got.fragments, want) {
		t.Fatalf("fragment bytes/order/dedup changed: %+v", got.fragments)
	}
	if got := analyzeBody([]byte(";")); !got.shape.ShellMeta || len(got.fragments) != 0 {
		t.Fatalf("short match disappeared: %+v", got)
	}
}

func FuzzSharedBodyScanMatchesIndependentShape(f *testing.F) {
	for _, data := range [][]byte{nil, []byte(";"), []byte("<a"), []byte("../"), []byte("/*"), []byte("%FF"), []byte("\xffUNION SELECT \x00"), []byte("ſleep(1) benchmarK(2) javaſcript:foo"), bytes.Repeat([]byte(";id "), 256)} {
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > BodyInspectBytes {
			data = data[:BodyInspectBytes]
		}
		p := analyzeBody(data)
		// Shape retains its independent MatchString path for query/header values.
		if !reflect.DeepEqual(p.shape, Shape(string(data))) {
			t.Fatal("shared scan changed a trait")
		}
		if !p.matches(data) || len(p.fragments) > maxFragments {
			t.Fatal("lost binding or bound")
		}
		for _, part := range p.fragments {
			if len(part.value) > maxFragmentBytes || part.offset < 0 || part.offset+len(part.value) > len(data) || part.value != string(data[part.offset:part.offset+len(part.value)]) {
				t.Fatal("fragment changed source bytes")
			}
		}
	})
}

func BenchmarkBodyAnalysisShapes(b *testing.B) {
	binary := make([]byte, 4096)
	for i := range binary {
		binary[i] = byte(i)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"ordinary4k", bytes.Repeat([]byte("ordinary uploaded payload "), 160)},
		{"ordinary64k", bytes.Repeat([]byte("ordinary uploaded payload "), 2600)[:BodyInspectBytes]},
		{"manyMatches64k", bytes.Repeat([]byte("x=1' OR 1=1 -- ;cmd <script> ../a &"), 2200)[:BodyInspectBytes]},
		{"binary4k", binary},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.data)))
			for b.Loop() {
				_ = analyzeBody(tc.data)
			}
		})
	}
}
