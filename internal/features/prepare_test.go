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
