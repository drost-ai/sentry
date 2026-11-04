package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
)

func TestFailedCatalogFactoryDoesNotOwnTypedNilBackend(t *testing.T) {
	e := newEnv(t)
	boom := errors.New("database startup refused")
	_, err := Open(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, CatalogFactory: func() (catalog.Backend, error) { var failed *pgcat.Backend; return failed, boom }})
	if !errors.Is(err, boom) {
		t.Fatalf("original factory error lost: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "catalog.db")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed database startup fell back to a local catalog")
	}
	// Failed initialization must also release the local directory reservation.
	s := e.open(t, nil)
	s.Close()
}
