package archive_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/ingest"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

func TestIndexedPendingWorkSurvivesBackupRestore(t *testing.T) {
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Minute})
	legacyBody := []byte("legacy pending across backup")
	legacy := e.commit("/legacy-backup", legacyBody)
	e.cfg.IndexedWork = true
	e.reopen()
	body := bytes.Repeat([]byte("indexed backup full bytes "), 10000)
	id := e.commit("/indexed-backup", body)
	if err := e.step(e.lease("before-backup")); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "backup")
	if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st}, backup); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "restored")
	if err := os.MkdirAll(dest, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := boltcat.Open(filepath.Join(dest, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, restored, _, err := migrate.RestoreCopy(ctx, backup, migrate.Destination{Backend: db, StateDir: dest, Discard: func(_ context.Context) error { return nil }, Open: func() (*store.Store, error) {
		return store.Open(store.Options{Dir: dest, KeyFile: e.keyFile, Installation: inst, Catalog: db, Clock: e.now})
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	e.st = restored
	e.dir = dest
	e.dsn = ""
	e.cfg.StagingDir = filepath.Join(dest, "archive-staging")
	e.cfg.IndexedWork = false
	e.ar, err = archive.New(restored, e.cfg, e.writer, e.reader, e.kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.ing = ingest.New(restored, nil)
	e.ing.AddExtender(e.ar.Extend)
	e.archiveAll()
	e.checkCommitted(legacy, legacyBody)
	e.checkCommitted(id, body)
}

func TestIndexedCatalogRefusesActualSchema13Writer(t *testing.T) {
	probe := os.Getenv("SENTRY_SCHEMA13_WRITER_PROBE")
	if probe == "" {
		t.Skip("requires actual schema13 predecessor")
	}
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Minute})
	body := []byte("old writers must not strand indexed-only work")
	id := e.commit("/schema14", body)
	raw, err := json.Marshal(struct{ Dir, KeyFile, Installation, DSN, Schema string }{e.dir, e.keyFile, inst, e.dsn, "sentry_arch"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "probe.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(probe, path).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 || !strings.Contains(string(out), fmt.Sprintf("schema=13: unsupported catalog schema version %d", store.SchemaVersion)) {
		t.Fatalf("actual old writer not refused: %s %v", out, err)
	}
	e.open()
	e.archiveAll()
	e.checkCommitted(id, body)
}

func TestActualSchema13PendingStateUpgradesToMixedIndexedAdmission(t *testing.T) {
	actualPendingUpgrade(t, 13, os.Getenv("SENTRY_SCHEMA13_CREATE_PROBE"), false)
}
func TestActualSchema14PendingStateUpgradesToSharedAndIndexedAdmission(t *testing.T) {
	actualPendingUpgrade(t, 14, os.Getenv("SENTRY_SCHEMA14_CREATE_PROBE"), true)
}

func actualPendingUpgrade(t *testing.T, version int, tool string, shared bool) {
	if tool == "" {
		t.Skip("requires actual predecessor state creator")
	}
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Minute})
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	sourceDir := filepath.Join(t.TempDir(), fmt.Sprintf("old%d-source", version))
	archiveDir := filepath.Join(t.TempDir(), fmt.Sprintf("old%d-archive", version))
	raw, err := json.Marshal(struct {
		Dir, KeyFile, Installation, RingDir, ArchiveDir string
		At                                              time.Time
	}{sourceDir, e.keyFile, inst, e.ring, archiveDir, e.now()})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "create.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command(tool, path).CombinedOutput()
	if err != nil {
		t.Fatalf("old writer fixture failed: %s %v", output, err)
	}
	var created struct {
		EvidenceID string
		Schema     int
	}
	if err := json.Unmarshal(output, &created); err != nil || created.Schema != version || created.EvidenceID == "" {
		t.Fatalf("not an actual old catalog: %s %v", output, err)
	}
	e.dir = sourceDir
	e.dsn = ""
	e.seq = 1
	e.shared = shared
	e.cfg.IndexedWork = true
	e.cfg.StagingDir = filepath.Join(sourceDir, "archive-staging")
	e.writer, err = objstore.OpenLocal(archiveDir, inst, objstore.RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	e.reader, err = objstore.OpenLocal(archiveDir, inst, objstore.RoleReader)
	if err != nil {
		t.Fatal(err)
	}
	e.deleter, err = objstore.OpenLocal(archiveDir, inst, objstore.RoleDeleter)
	if err != nil {
		t.Fatal(err)
	}
	e.open()
	if err := e.st.View(func(tx *store.Tx) error {
		if string(tx.GetRaw("meta", "schema_version")) != fmt.Sprint(store.SchemaVersion) {
			t.Fatal("catalog was not upgraded")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if e.item(archive.QueueRecords, created.EvidenceID) == nil {
		t.Fatal("old pending work was not retained")
	}
	body := []byte("new indexed after actual upgrade")
	fresh := e.commit(fmt.Sprintf("/after-real%d-upgrade", version), body)
	if e.item(archive.QueueRecords, fresh) != nil {
		t.Fatal("new data did not use indexed admission")
	}
	if shared {
		status, err := e.st.SharedPayloadStatus()
		if err != nil || !status.Admission || status.FilesPublished == 0 {
			t.Fatalf("new data did not publish shared payloads: %+v %v", status, err)
		}
		// Disabling admission must still recover both actual old pending work
		// and shared members published before this restart.
		if err := e.st.Close(); err != nil {
			t.Fatal(err)
		}
		e.shared = false
		e.open()
	}
	e.archiveAll()
	e.checkCommitted(created.EvidenceID, []byte(fmt.Sprintf("actual schema%d pending evidence", version)))
	e.checkCommitted(fresh, body)
}
