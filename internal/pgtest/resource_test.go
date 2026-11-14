package pgtest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestResourceProfileKeepsDefaultAndRejectsDrift(t *testing.T) {
	t.Setenv("SENTRY_PGTEST_SQL_STATEMENTS", "")
	saved := resourceProfile
	resourceProfile = ""
	t.Cleanup(func() { resourceProfile = saved })
	t.Setenv("SENTRY_PGTEST_RESOURCE_PROFILE", "")
	if args, err := resourceSettings(); err != nil || len(args) != 0 {
		t.Fatalf("default changed: %v %v", args, err)
	}
	t.Setenv("SENTRY_PGTEST_RESOURCE_PROFILE", "capacity-4c8g-v1")
	want := []string{"-c", "shared_buffers=1GB", "-c", "max_wal_size=8GB"}
	if args, err := resourceSettings(); err != nil || !reflect.DeepEqual(args, want) {
		t.Fatalf("profile %+v %v", args, err)
	}
	t.Setenv("SENTRY_PGTEST_RESOURCE_PROFILE", "capacity-4c8g-v2")
	wantV2 := []string{"-c", "shared_buffers=2GB", "-c", "max_wal_size=16GB", "-c", "checkpoint_timeout=15min", "-c", "wal_compression=lz4"}
	if args, err := resourceSettings(); err != nil || !reflect.DeepEqual(args, wantV2) {
		t.Fatalf("second profile %+v %v", args, err)
	}
	// Adding a profile must leave the first one's settings exactly as they were.
	t.Setenv("SENTRY_PGTEST_RESOURCE_PROFILE", "capacity-4c8g-v1")
	if args, err := resourceSettings(); err != nil || !reflect.DeepEqual(args, want) {
		t.Fatalf("first profile changed %+v %v", args, err)
	}
	resourceProfile = "default"
	if _, err := resourceSettings(); err == nil {
		t.Fatal("linked artifact silently changed profile")
	}
	resourceProfile = ""
	t.Setenv("SENTRY_PGTEST_RESOURCE_PROFILE", "arbitrary")
	if _, err := resourceSettings(); err == nil {
		t.Fatal("unknown resource profile accepted")
	}
}

// capacityProfiles are the declared resource profiles a release may be
// qualified on. Each keeps durability and isolation exactly as the default.
var capacityProfiles = []struct {
	name                   string
	sharedBuffers, maxWAL  int64
	checkpointTimeout, wal string
}{
	{"capacity-4c8g-v1", 1 << 30, 8 << 30, "5min", "off"},
	{"capacity-4c8g-v2", 2 << 30, 16 << 30, "15min", "lz4"},
}

// startProfile starts a server of its own under profile (not Shared, whose
// profile is fixed for the test process) and stops it at the end of the test.
func startProfile(t *testing.T, profile string) *Server {
	t.Helper()
	if !Available() {
		if os.Getenv("SENTRY_POSTGRES_REQUIRED") == "1" {
			t.Fatal("PostgreSQL required")
		}
		t.Skip("PostgreSQL unavailable")
	}
	saved := resourceProfile
	resourceProfile = ""
	t.Cleanup(func() { resourceProfile = saved })
	t.Setenv("SENTRY_PGTEST_RESOURCE_PROFILE", profile)
	t.Setenv("SENTRY_PGTEST_SQL_STATEMENTS", "")
	s, err := start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopOwned(s.cmd, s.exited, s.Dir) })
	return s
}

// stopOwned stops a server this test started (its own process group) and
// removes its temporary directory.
func stopOwned(cmd *exec.Cmd, exited <-chan struct{}, dataDir string) {
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGINT)
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-exited
	}
	_ = os.RemoveAll(filepath.Dir(dataDir))
}

// Every declared profile runs with exactly its declared settings and with
// durability and isolation unchanged: fsync, full-page writes and synchronous
// commit on, WAL at replica level, serializable writer transactions.
func TestCapacityResourceProfilesPreserveDurability(t *testing.T) {
	for _, p := range capacityProfiles {
		t.Run(p.name, func(t *testing.T) {
			s := startProfile(t, p.name)
			conn, err := pgx.Connect(t.Context(), s.SuperDSN("postgres"))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close(context.Background())
			var memory, wal int64
			var fsync, full, sync, level, checkpoint, compression string
			err = conn.QueryRow(t.Context(), "SELECT pg_size_bytes(current_setting('shared_buffers')),pg_size_bytes(current_setting('max_wal_size')),current_setting('fsync'),current_setting('full_page_writes'),current_setting('synchronous_commit'),current_setting('wal_level'),current_setting('checkpoint_timeout'),current_setting('wal_compression')").Scan(&memory, &wal, &fsync, &full, &sync, &level, &checkpoint, &compression)
			if err != nil || memory != p.sharedBuffers || wal != p.maxWAL || checkpoint != p.checkpointTimeout || compression != p.wal {
				t.Fatalf("declared settings: shared_buffers %d max_wal_size %d checkpoint_timeout %s wal_compression %s: %v", memory, wal, checkpoint, compression, err)
			}
			if fsync != "on" || full != "on" || sync != "on" || level != "replica" {
				t.Fatalf("durability changed: fsync %s full_page_writes %s synchronous_commit %s wal_level %s", fsync, full, sync, level)
			}
			tx, err := conn.BeginTx(t.Context(), pgx.TxOptions{IsoLevel: pgx.Serializable})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			var isolation string
			if err := tx.QueryRow(t.Context(), "SHOW transaction_isolation").Scan(&isolation); err != nil || isolation != "serializable" {
				t.Fatalf("isolation %q %v", isolation, err)
			}
		})
	}
}
