// Package pgtest runs a real PostgreSQL server for tests: initdb into a
// private temporary directory, a postgres process listening on a private
// Unix socket and a loopback port, password (SCRAM) authentication, and one
// fresh database per test with separate schema-owner and runtime roles.
// SENTRY_PGTEST_PRESERVE=1 retains those private databases/files for forensic
// qualification; the watchdog still stops every server on test-process exit.
//
// The server belongs to the test process: a watchdog stops it and removes
// its data directory when the test process exits, including when the test
// binary is killed, so an interrupted run leaves no server behind.
//
// Binaries come from SENTRY_POSTGRES_BIN (a directory holding initdb and
// postgres), then PATH, then common install locations. Without them the
// calling test is skipped, unless SENTRY_POSTGRES_REQUIRED=1 (qualification
// runs), which turns a missing server into a failure.
//
// SENTRY_PGTEST_WAL_SYNC_METHOD overrides the server's wal_sync_method, for
// diagnostic runs that compare sync costs only: on macOS any value other
// than fsync_writethrough leaves commits in the drive's volatile cache.
package pgtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Server is a running PostgreSQL server.
type Server struct {
	Dir      string // data directory
	Socket   string // Unix socket directory
	Port     int
	Version  string // server_version
	Bin      string
	password string
	preserve bool // explicit forensic qualification: retain databases and files
	cmd      *exec.Cmd
	exited   chan struct{}
}

var (
	once    sync.Once
	shared  *Server
	initErr error
)

// Shared returns the test process's server, starting it on first use.
func Shared(t testing.TB) *Server {
	t.Helper()
	once.Do(func() { shared, initErr = start() })
	if initErr != nil {
		if os.Getenv("SENTRY_POSTGRES_REQUIRED") == "1" {
			t.Fatalf("PostgreSQL required: %v", initErr)
		}
		t.Skipf("PostgreSQL unavailable (set SENTRY_POSTGRES_BIN; SENTRY_POSTGRES_REQUIRED=1 makes this a failure): %v", initErr)
	}
	select {
	case <-shared.exited:
		t.Fatal("the test PostgreSQL server exited")
	default:
	}
	return shared
}

// Available reports whether a server can be started, without skipping.
func Available() bool {
	_, err := findBin()
	return err == nil
}

func findBin() (string, error) {
	if dir := os.Getenv("SENTRY_POSTGRES_BIN"); dir != "" {
		if _, err := os.Stat(filepath.Join(dir, "initdb")); err != nil {
			return "", fmt.Errorf("SENTRY_POSTGRES_BIN=%s has no initdb", dir)
		}
		return dir, nil
	}
	if p, err := exec.LookPath("initdb"); err == nil {
		return filepath.Dir(p), nil
	}
	for _, dir := range []string{"/opt/homebrew/opt/postgresql@17/bin", "/usr/local/opt/postgresql@17/bin", "/usr/lib/postgresql/17/bin", "/opt/homebrew/opt/postgresql@18/bin", "/usr/lib/postgresql/18/bin"} {
		if _, err := os.Stat(filepath.Join(dir, "initdb")); err == nil {
			return dir, nil
		}
	}
	return "", fmt.Errorf("no PostgreSQL initdb found")
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func preserveRequested() (bool, error) {
	switch os.Getenv("SENTRY_PGTEST_PRESERVE") {
	case "", "0":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, fmt.Errorf("SENTRY_PGTEST_PRESERVE must be0or1")
	}
}

func start() (*Server, error) {
	preserve, err := preserveRequested()
	if err != nil {
		return nil, err
	}
	predicateArgs, err := predicateSettings()
	if err != nil {
		return nil, err
	}
	resourceArgs, err := resourceSettings()
	if err != nil {
		return nil, err
	}
	bin, err := findBin()
	if err != nil {
		return nil, err
	}
	root, err := os.MkdirTemp("", "sentry-pgtest-")
	if err != nil {
		return nil, err
	}
	s := &Server{preserve: preserve, Dir: filepath.Join(root, "data"), Socket: filepath.Join(root, "s"), Bin: bin, password: randomHex(16), exited: make(chan struct{})}
	os.Mkdir(s.Socket, 0o700)
	pwfile := filepath.Join(root, "pw")
	if err := os.WriteFile(pwfile, []byte(s.password+"\n"), 0o600); err != nil {
		return nil, err
	}
	out, err := exec.Command(filepath.Join(bin, "initdb"), "-D", s.Dir, "-U", "postgres", "--pwfile", pwfile, "-A", "scram-sha-256", "-E", "UTF8", "--locale=C", "--no-instructions").CombinedOutput()
	os.Remove(pwfile)
	if err != nil {
		os.RemoveAll(root)
		return nil, fmt.Errorf("initdb: %v: %s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.RemoveAll(root)
		return nil, err
	}
	s.Port = l.Addr().(*net.TCPAddr).Port
	l.Close()
	args := []string{"-D", s.Dir, "-k", s.Socket, "-p", strconv.Itoa(s.Port), "-c", "listen_addresses=127.0.0.1",
		"-c", "fsync=on", "-c", "synchronous_commit=on", "-c", "full_page_writes=on", "-c", "max_connections=200",
		"-c", "log_statement=none", "-c", "logging_collector=off"}
	args = append(args, predicateArgs...)
	args = append(args, resourceArgs...)
	if runtime.GOOS == "darwin" {
		// On macOS only F_FULLFSYNC flushes the drive cache; PostgreSQL's
		// default sync does not (docs: wal_sync_method).
		args = append(args, "-c", "wal_sync_method=fsync_writethrough")
	}
	if m := os.Getenv("SENTRY_PGTEST_WAL_SYNC_METHOD"); m != "" {
		args = append(args, "-c", "wal_sync_method="+m)
	}
	logf, err := os.OpenFile(filepath.Join(root, "postgres.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(filepath.Join(bin, "postgres"), args...)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		os.RemoveAll(root)
		return nil, err
	}
	s.cmd = cmd
	go func() { cmd.Wait(); logf.Close(); close(s.exited) }()
	// The watchdog always stops the server. Explicit forensic qualification
	// retains all private files/databases, including on failed or killed runs.
	cleanup := fmt.Sprintf("rm -rf %q", root)
	if preserve {
		cleanup = ":"
	}
	watchdog := exec.Command("/bin/sh", "-c", fmt.Sprintf(
		`while kill -0 %d 2>/dev/null; do sleep 0.5; done; kill -INT %d 2>/dev/null; i=0; while kill -0 %d 2>/dev/null && [ $i -lt 60 ]; do sleep 0.5; i=$((i+1)); done; kill -KILL %d 2>/dev/null; %s`,
		os.Getpid(), cmd.Process.Pid, cmd.Process.Pid, cmd.Process.Pid, cleanup))
	watchdog.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := watchdog.Start(); err != nil {
		cmd.Process.Kill()
		return nil, err
	}
	go watchdog.Wait()
	deadline := time.Now().Add(30 * time.Second)
	for {
		conn, err := pgx.Connect(context.Background(), s.SuperDSN("postgres"))
		if err == nil {
			conn.QueryRow(context.Background(), "SHOW server_version").Scan(&s.Version)
			setup := []string{
				"CREATE ROLE sentry_owner LOGIN PASSWORD '" + s.password + "'",
				"CREATE ROLE sentry_runtime LOGIN PASSWORD '" + s.password + "'",
				"CREATE ROLE sentry_other LOGIN PASSWORD '" + s.password + "'",
			}
			for _, q := range setup {
				if _, err := conn.Exec(context.Background(), q); err != nil {
					conn.Close(context.Background())
					return nil, fmt.Errorf("role setup: %v", err)
				}
			}
			conn.Close(context.Background())
			return s, nil
		}
		select {
		case <-s.exited:
			data, _ := os.ReadFile(filepath.Join(root, "postgres.log"))
			return nil, fmt.Errorf("postgres exited: %s", bytes.TrimSpace(data))
		default:
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("postgres did not accept connections: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// LogPath is the server log (statements are not logged).
func (s *Server) LogPath() string { return filepath.Join(filepath.Dir(s.Dir), "postgres.log") }

func (s *Server) dsn(user, db string, tcp bool) string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(user, s.password), Path: "/" + db}
	q := url.Values{}
	if tcp {
		u.Host = "127.0.0.1:" + strconv.Itoa(s.Port)
	} else {
		q.Set("host", s.Socket)
		q.Set("port", strconv.Itoa(s.Port))
	}
	q.Set("sslmode", "disable")
	q.Set("application_name", "sentry-test")
	u.RawQuery = q.Encode()
	return u.String()
}

// SuperDSN connects as the bootstrap superuser over the Unix socket.
func (s *Server) SuperDSN(db string) string { return s.dsn("postgres", db, false) }

// Database is one fresh database with its schema-owner and runtime DSNs.
type Database struct {
	Name       string
	OwnerDSN   string // schema owner (migrations), Unix socket
	RuntimeDSN string // runtime role, loopback TCP
	OtherDSN   string // an unrelated role with no grants
	server     *Server
}

// NewDatabase creates a fresh database owned by the schema-owner role and
// drops it when the test ends.
func (s *Server) NewDatabase(t testing.TB) *Database {
	t.Helper()
	name := "t_" + randomHex(8)
	conn, err := pgx.Connect(context.Background(), s.SuperDSN("postgres"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(), "CREATE DATABASE "+name+" OWNER sentry_owner"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s.preserve {
			return
		}
		c, err := pgx.Connect(context.Background(), s.SuperDSN("postgres"))
		if err != nil {
			return
		}
		defer c.Close(context.Background())
		c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	return &Database{Name: name, OwnerDSN: s.dsn("sentry_owner", name, false), RuntimeDSN: s.dsn("sentry_runtime", name, true), OtherDSN: s.dsn("sentry_other", name, true), server: s}
}

// Password returns the test roles' password (for leak scans).
func (s *Server) Password() string { return s.password }

// Super runs statements as the superuser in db.
func (s *Server) Super(t testing.TB, db string, stmts ...string) {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), s.SuperDSN(db))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	for _, q := range stmts {
		if _, err := conn.Exec(context.Background(), q); err != nil {
			t.Fatalf("%s: %v", strings.SplitN(q, " ", 3)[0], err)
		}
	}
}

// Restart stops the server (fast shutdown) and starts it again on the same
// directory and port, as a database restart.
func (s *Server) Restart(t testing.TB) {
	t.Helper()
	s.cmd.Process.Signal(syscall.SIGINT)
	select {
	case <-s.exited:
	case <-time.After(30 * time.Second):
		t.Fatal("postgres did not stop")
	}
	s.startAgain(t, 30*time.Second)
}

// Crash kills every process of the server at once, as when its host or
// container dies, and starts it again on the same directory and port; the
// new server replays the WAL. PostgreSQL starts each child process in its
// own session, so they are found in pg_stat_activity: the postmaster's
// process group holds the postmaster alone. It returns when the old
// processes have all exited and the new server accepts connections.
func (s *Server) Crash(t testing.TB) (killed, accepting time.Time) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, s.SuperDSN("postgres"))
	if err != nil {
		t.Fatal(err)
	}
	var pids []int
	rows, err := conn.Query(ctx, "SELECT pid FROM pg_stat_activity")
	if err == nil {
		for rows.Next() {
			var pid int
			if err = rows.Scan(&pid); err != nil {
				break
			}
			pids = append(pids, pid)
		}
		rows.Close()
		if err == nil {
			err = rows.Err()
		}
	}
	conn.Close(context.Background())
	if err != nil || len(pids) == 0 {
		t.Fatal("cannot list the server's processes", err)
	}
	killed = time.Now()
	syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
	for _, pid := range pids {
		syscall.Kill(pid, syscall.SIGKILL) // may already be gone
	}
	select {
	case <-s.exited:
	case <-ctx.Done():
		t.Fatal("the killed postmaster did not exit")
	}
	// A new postmaster refuses to start while an old process is still
	// attached to the old shared memory.
	for _, pid := range pids {
		for !processGone(pid) {
			select {
			case <-ctx.Done():
				t.Fatalf("server process %d did not exit", pid)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	// Crash recovery replays the WAL written since the last checkpoint,
	// which a large checkpoint interval makes long.
	s.startAgain(t, 10*time.Minute)
	return killed, time.Now()
}

// processGone reports whether a killed server process no longer holds
// anything. A zombie has released its memory, the shared segment included,
// but still answers kill(pid, 0): when the postmaster dies its children are
// reparented to PID 1, which in a container may be this very process (a Go
// test binary does not reap them). An orphan of ours is reaped here; a
// zombie that is someone else's counts as gone.
func processGone(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return true
	}
	var status syscall.WaitStatus
	if reaped, err := syscall.Wait4(pid, &status, syscall.WNOHANG, nil); err == nil && reaped == pid {
		return true
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false // no /proc (macOS): its own init reaps orphans
	}
	// The state follows the parenthesised command name: "pid (comm) S ...".
	if i := bytes.LastIndexByte(stat, ')'); i >= 0 && i+2 < len(stat) {
		return stat[i+2] == 'Z'
	}
	return false
}

// startAgain starts the stopped server on its directory and port and waits,
// at most within, until it accepts connections.
func (s *Server) startAgain(t testing.TB, within time.Duration) {
	t.Helper()
	args := s.cmd.Args[1:]
	logf, err := os.OpenFile(s.LogPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(s.Bin, "postgres"), args...)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	s.cmd, s.exited = cmd, make(chan struct{})
	exited := s.exited
	go func() { cmd.Wait(); logf.Close(); close(exited) }()
	// The watchdog still names the first process; register a new one.
	watchdog := exec.Command("/bin/sh", "-c", fmt.Sprintf(`while kill -0 %d 2>/dev/null; do sleep 0.5; done; kill -INT %d 2>/dev/null`, os.Getpid(), cmd.Process.Pid))
	watchdog.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	watchdog.Start()
	go watchdog.Wait()
	deadline := time.Now().Add(within)
	for {
		conn, err := pgx.Connect(context.Background(), s.SuperDSN("postgres"))
		if err == nil {
			conn.Close(context.Background())
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("postgres did not come back: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
