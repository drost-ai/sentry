package keyinit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/sensor/spool"
)

func secret(t *testing.T, data []byte, mode os.FileMode) (root, file string) {
	t.Helper()
	root = t.TempDir()
	generation := filepath.Join(root, "..2026_11_22_00_00_00.123")
	if err := os.Mkdir(generation, 0o750); err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(generation, keyName)
	if err := os.WriteFile(file, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(generation), filepath.Join(root, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..data/"+keyName, filepath.Join(root, keyName)); err != nil {
		t.Fatal(err)
	}
	return root, file
}

func sampleKey(t *testing.T) ([]byte, string) {
	t.Helper()
	data, id, err := seal.NewKeyFileBytes("sensor-spool")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n'), id
}

func TestProjectionStagesSamePrivateKey(t *testing.T) {
	data, id := sampleKey(t)
	projection, file := secret(t, data, 0o440)
	destination := t.TempDir()
	if _, err := seal.LoadKeyFile(filepath.Join(projection, keyName)); !errors.Is(err, seal.ErrKeyPermissions) {
		t.Fatalf("direct strict key read did not reproduce the projection refusal: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := prepare(projection, destination); err != nil {
			t.Fatal(err)
		}
	}
	final := filepath.Join(destination, keyName)
	if key, err := seal.LoadKeyFile(final); err != nil || key.ID() != id {
		t.Fatalf("private staged key did not retain identity: %v", err)
	}
	oldInfo, _ := os.Stat(file)
	newInfo, _ := os.Lstat(final)
	if oldInfo.Mode().Perm() != 0o440 || newInfo.Mode().Perm() != 0o600 || os.SameFile(oldInfo, newInfo) {
		t.Fatal("source permissions changed or destination is not a separate owner-only copy")
	}
	replacement, _ := sampleKey(t)
	next := filepath.Join(projection, "..next")
	if err := os.Mkdir(next, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(next, keyName), replacement, 0o440); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(projection, "..data-next")
	if err := os.Symlink(filepath.Base(next), link); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(link, filepath.Join(projection, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := prepare(projection, destination); err == nil {
		t.Fatal("a pod-lifetime key replacement succeeded")
	}
	if got, err := os.ReadFile(final); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("existing staged key changed: %v", err)
	}
}

func TestBadProjectionsLeaveNoPublishedKey(t *testing.T) {
	valid, _ := sampleKey(t)
	for _, item := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"bad-document", []byte("not-a-key"), 0o440},
		{"group-write", valid, 0o460},
		{"world-read", valid, 0o444},
		{"too-large", bytes.Repeat([]byte("x"), keyMax+1), 0o440},
	} {
		t.Run(item.name, func(t *testing.T) {
			projected, _ := secret(t, item.data, item.mode)
			out := t.TempDir()
			if err := prepare(projected, out); err == nil {
				t.Fatal("invalid projection succeeded")
			}
			files, err := os.ReadDir(out)
			if err != nil || len(files) != 0 {
				t.Fatalf("failure left a staged key: %v", err)
			}
		})
	}
	t.Run("escaping-link", func(t *testing.T) {
		_, external := secret(t, valid, 0o440)
		bound := t.TempDir()
		if err := os.Symlink(external, filepath.Join(bound, keyName)); err != nil {
			t.Fatal(err)
		}
		if err := prepare(bound, t.TempDir()); err == nil {
			t.Fatal("key source outside the projection was accepted")
		}
	})
	t.Run("destination-link", func(t *testing.T) {
		projected, _ := secret(t, valid, 0o440)
		out := t.TempDir()
		if err := os.Symlink(filepath.Join(projected, keyName), filepath.Join(out, keyName)); err != nil {
			t.Fatal(err)
		}
		if err := prepare(projected, out); err == nil {
			t.Fatal("a destination symlink was accepted")
		}
	})
}

func TestLegacyCheckpointReopensAcrossPodReplacements(t *testing.T) {
	data, _ := sampleKey(t)
	legacy := filepath.Join(t.TempDir(), keyName)
	if err := os.WriteFile(legacy, data, 0o600); err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	dir := filepath.Join(state, "spool")
	opts := spool.Options{Dir: dir, KeyFile: legacy, Installation: "eks-audit", Producers: map[string]string{"target": "audit"}}
	s, err := spool.Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := []byte(`{"stream":"audit","cursor":"original"}`)
	if _, err := s.Commit(nil, map[string][]byte{"cloudwatch": checkpoint}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	projection, _ := secret(t, data, 0o440)
	for i := 0; i < 2; i++ {
		// Model recursive fsGroup applied to files in a restored/existing PVC.
		db := filepath.Join(dir, "spool.db")
		if err := os.Chmod(dir, 0o770); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(db, 0o660); err != nil {
			t.Fatal(err)
		}
		podKey := t.TempDir()
		if err := prepare(projection, podKey); err != nil {
			t.Fatal(err)
		}
		if err := restorePrivateSpool(state); err != nil {
			t.Fatal(err)
		}
		opts.KeyFile = filepath.Join(podKey, keyName)
		s, err := spool.Open(opts)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.ReadCursor("cloudwatch")
		if err != nil || !bytes.Equal(got, checkpoint) || len(s.Notices()) != 0 {
			t.Fatalf("reopened spool did not preserve its checkpoint and custody: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		dbInfo, _ := os.Stat(db)
		if dbInfo.Mode().Perm() != 0o600 {
			t.Fatal("restored spool database remained group-accessible")
		}
		items, _ := os.ReadDir(dir)
		if len(items) != 1 || items[0].Name() != "spool.db" {
			t.Fatal("key material was unnecessarily placed in the persistent spool")
		}
	}
}

func TestRestoreRefusesForeignSpoolPath(t *testing.T) {
	state := t.TempDir()
	foreign := filepath.Join(t.TempDir(), "outside")
	if err := os.Mkdir(foreign, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(foreign, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, filepath.Join(state, "spool")); err != nil {
		t.Fatal(err)
	}
	if err := restorePrivateSpool(state); err == nil {
		t.Fatal("spool symlink was accepted")
	}
	info, _ := os.Stat(foreign)
	if info.Mode().Perm() != 0o770 {
		t.Fatal("foreign storage changed")
	}
}
