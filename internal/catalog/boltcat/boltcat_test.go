package boltcat

import (
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/catalogtest"
)

func TestConformance(t *testing.T) {
	catalogtest.Run(t, catalogtest.Factory{
		Open: func(t *testing.T) catalog.Backend {
			b, err := Open(filepath.Join(t.TempDir(), "catalog.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { b.Close() })
			reopenPath[t.Name()] = b.path
			return b
		},
		Reopen: func(t *testing.T) catalog.Backend {
			b, err := Open(reopenPath[t.Name()])
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}

var reopenPath = map[string]string{}

func TestSecondOpenIsLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.db")
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := Open(path); err != catalog.ErrLocked {
		t.Fatalf("second open: %v", err)
	}
}
