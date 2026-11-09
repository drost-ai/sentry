package testenv

import (
	"bytes"
	"errors"
	"testing"
)

type failedLogSink struct{}

func (failedLogSink) Write([]byte) (int, error) { return 0, errors.New("diagnostic disk failed") }
func TestLogMirrorRetainsBufferAndStickyFailure(t *testing.T) {
	var b SyncBuffer
	var mirror bytes.Buffer
	b.SetMirror(&mirror)
	if _, err := b.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	if b.String() != "first" || mirror.String() != "first" {
		t.Fatal("log evidence lost")
	}
	b.SetMirror(failedLogSink{})
	if _, err := b.Write([]byte("second")); err == nil || b.MirrorError() == nil {
		t.Fatal("failed forensic capture was silent")
	}
	b.SetMirror(nil)
	if _, err := b.Write([]byte("third")); err != nil {
		t.Fatal(err)
	}
	if b.String() != "firstsecondthird" || b.MirrorError() == nil {
		t.Fatal("mirror failure cleared or buffer lost")
	}
}
