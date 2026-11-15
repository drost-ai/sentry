package pgtest

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// This owns a fresh isolated server, not Shared. The process group comes from
// start's Setpgid and never contains another fixture or a customer server.
// Every declared profile: v2 also compresses full-page images, so the
// replay of compressed WAL is exercised there.
func TestCapacityProfilesReplayAcknowledgedWALAfterProcessCrash(t *testing.T) {
	for _, p := range capacityProfiles {
		t.Run(p.name, func(t *testing.T) { replayAfterCrash(t, p.name) })
	}
}

func replayAfterCrash(t *testing.T, profile string) {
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
	live := s.cmd
	done := s.exited
	t.Cleanup(func() { stopOwned(live, done, s.Dir) })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, s.SuperDSN("postgres"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "CREATE TABLE resource_recovery(k integer PRIMARY KEY, v bytea NOT NULL); CHECKPOINT"); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	value := bytes.Repeat([]byte("synthetic committed recovery bytes\\x00"), 1024)
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	for n := 0; n < 64; n++ {
		if _, err := tx.Exec(ctx, "INSERT INTO resource_recovery VALUES($1,$2)", n, value); err != nil {
			tx.Rollback(ctx)
			conn.Close(ctx)
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	// Every server process: PostgreSQL starts each child in its own session,
	// so the postmaster's process group holds the postmaster alone.
	var pids []int
	rows, err := conn.Query(ctx, "SELECT pid FROM pg_stat_activity")
	if err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	for rows.Next() {
		var pid int
		if err := rows.Scan(&pid); err != nil {
			rows.Close()
			conn.Close(ctx)
			t.Fatal(err)
		}
		pids = append(pids, pid)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(pids) == 0 {
		conn.Close(ctx)
		t.Fatal("cannot list the server's processes", err)
	}
	// The whole server crashes at once (as when the container is killed). No
	// checkpoint is requested after the acknowledged commit.
	if err := syscall.Kill(-live.Process.Pid, syscall.SIGKILL); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	for _, pid := range pids {
		syscall.Kill(pid, syscall.SIGKILL) // may already be gone
	}
	<-done
	conn.Close(ctx)
	// A new postmaster refuses to start while any old process is still
	// attached to the old shared memory: wait until every one has exited.
	for _, pid := range pids {
		for syscall.Kill(pid, 0) == nil {
			select {
			case <-ctx.Done():
				t.Fatalf("server process %d did not exit", pid)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	log, err := os.OpenFile(filepath.Join(filepath.Dir(s.Dir), "recovery-test.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.Command(s.cmd.Path, s.cmd.Args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = log
	cmd.Stderr = log
	started := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	live = cmd
	done = make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	var recovered *pgx.Conn
	for {
		recovered, err = pgx.Connect(ctx, s.SuperDSN("postgres"))
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("recovery timed out", err)
		case <-done:
			tail, _ := os.ReadFile(filepath.Join(filepath.Dir(s.Dir), "recovery-test.log"))
			if len(tail) > 4000 {
				tail = tail[len(tail)-4000:]
			}
			t.Fatalf("recovery server exited: %v\n%s", err, tail)
		case <-time.After(20 * time.Millisecond):
		}
	}
	defer recovered.Close(context.Background())
	var count int
	if err := recovered.QueryRow(ctx, "SELECT count(*) FROM resource_recovery WHERE v=$1", value).Scan(&count); err != nil || count != 64 {
		t.Fatalf("acknowledged WAL lost after process crash: count=%d err=%v", count, err)
	}
	t.Logf("%s: local process-crash replay verified %d rows after %s; not a power-loss or loaded-production recovery-time qualification", profile, count, time.Since(started))
}
