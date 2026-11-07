package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectedCopyRetryRefusesInvalidRequestBeforeOpeningCatalog(t *testing.T) {
	for _, raw := range []string{`{"unknown_field":true}`, `{} {}`, `{`, string(make([]byte, 17000)), `{}` + strings.Repeat(" ", 16<<10) + `x`} {
		p := filepath.Join(t.TempDir(), "request.json")
		if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := archiveCopyRetry([]string{"-config", "missing-config.json", "-request", p}, io.Discard, io.Discard); err == nil {
			t.Fatal("malformed request accepted")
		}
	}
}
