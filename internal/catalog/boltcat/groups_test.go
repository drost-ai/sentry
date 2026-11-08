package boltcat

import (
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/catalogtest"
	"path/filepath"
	"testing"
)

func TestNativeGroups(t *testing.T) {
	catalogtest.RunGroups(t, func(t *testing.T) catalog.Backend {
		b, err := Open(filepath.Join(t.TempDir(), "groups.db"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	})
}

func TestNativeGroupMembership(t *testing.T) {
	catalogtest.RunGroupMembership(t, func(t *testing.T) catalog.Backend {
		b, err := Open(filepath.Join(t.TempDir(), "membership.db"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	})
}

func TestNativeGroupReadGuard(t *testing.T) {
	catalogtest.RunGroupReadGuard(t, func(t *testing.T) catalog.Backend {
		b, err := Open(filepath.Join(t.TempDir(), "read-guard.db"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	})
}
