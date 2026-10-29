package tetragon

import (
	"bufio"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

// The fixture is real Tetragon v1.7.1 export output from the KS-01
// prototype on a kind node (kernel 6.8, containerd 2.3.4): a busybox pod
// running known harmless commands (ground truth in the qualification
// records): sh -c true; an echo with non-UTF-8 and quoted arguments; an
// exec into sleep; an orphaned sleep; reading an allowed and a refused
// scratch file; a rename; a connection to a Service; a connection to an
// unreachable address.
func loadFixture(t *testing.T) []*Event {
	t.Helper()
	f, err := os.Open("testdata/kind-worker.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	var out []*Event
	for sc.Scan() {
		ev, err := Parse(sc.Bytes())
		if errors.Is(err, ErrIgnored) {
			continue
		}
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		out = append(out, ev)
	}
	return out
}

func clientEvents(evs []*Event) []*Event {
	var out []*Event
	for _, e := range evs {
		if e.PodName == "e05-client" {
			out = append(out, e)
		}
	}
	return out
}

func find(evs []*Event, pred func(*Event) bool) *Event {
	for _, e := range evs {
		if pred(e) {
			return e
		}
	}
	return nil
}

func TestShortProcessLifecycle(t *testing.T) {
	evs := clientEvents(loadFixture(t))
	exec := find(evs, func(e *Event) bool { return e.Exec != nil && string(e.Exec.Argv) == "-c true" })
	if exec == nil || exec.Exec.Acquisition != contract.AcquireKernelEvent || exec.Exec.Process.Binary != "/bin/sh" {
		t.Fatalf("sh -c true exec: %+v", exec)
	}
	exit := find(evs, func(e *Event) bool { return e.Exit != nil && e.Exit.Process.ExecID == exec.Exec.Process.ExecID })
	if exit == nil || exit.Exit.Status == nil || *exit.Exit.Status != 0 || !exit.Exit.OutcomeKnown {
		t.Fatalf("sh -c true exit: %+v", exit)
	}
	if exec.ContainerID != "containerd://9395c80134d2195893d44ae1b7c3c2a9c11381e3d44d583bf1c77e027dd3c962" || exec.PodUID != "28d64e45-61d4-4593-b454-95b142203ce4" {
		t.Fatalf("container facts: %s %s", exec.ContainerID, exec.PodUID)
	}
	if node, ok := ExecNode(exec.Exec.Process.ExecID); !ok || node != "e05-conv-worker" || exec.NodeName != node {
		t.Fatalf("exec node %q %v", node, ok)
	}
}

func TestReExecKeepsThePIDWithNewExecIdentity(t *testing.T) {
	evs := clientEvents(loadFixture(t))
	sh := find(evs, func(e *Event) bool { return e.Exec != nil && string(e.Exec.Argv) == `-c "exec /bin/sleep 0.1"` })
	sleep := find(evs, func(e *Event) bool { return e.Exec != nil && string(e.Exec.Argv) == "0.1" })
	if sh == nil || sleep == nil || sh.Exec.Process.PID != sleep.Exec.Process.PID {
		t.Fatalf("re-exec pair: %v %v", sh, sleep)
	}
	if sh.Exec.Process.ExecID == sleep.Exec.Process.ExecID {
		t.Fatal("a re-exec reused the exec identity")
	}
	if find(evs, func(e *Event) bool { return e.Exit != nil && e.Exit.Process.ExecID == sleep.Exec.Process.ExecID }) == nil {
		t.Fatal("the re-executed image has no exit")
	}
}

func TestArgumentsAreLossyAndSaidToBe(t *testing.T) {
	evs := clientEvents(loadFixture(t))
	echo := find(evs, func(e *Event) bool { return e.Exec != nil && e.Exec.Process.Binary == "/bin/echo" })
	if echo == nil {
		t.Fatal("no echo exec")
	}
	argv := string(echo.Exec.Argv)
	// Ground truth: two bytes \377\376, "arg with space", q"uote.
	if echo.Exec.ArgvForm != contract.ArgvJoinedLossy || !strings.Contains(argv, "�") || !strings.Contains(argv, `"arg with space"`) || !strings.Contains(argv, `q"uote`) {
		t.Fatalf("echo argv %q form %s", argv, echo.Exec.ArgvForm)
	}
}

func TestFileAttemptAndResult(t *testing.T) {
	evs := clientEvents(loadFixture(t))
	refused := find(evs, func(e *Event) bool {
		return e.File != nil && e.File.Operation == contract.FileOpOpen && e.File.Path == "/e05-scratch/locked" && e.File.Result == contract.FileResultRefused
	})
	if refused == nil || refused.File.Errno != 13 || refused.File.PathKind != "process_supplied" {
		t.Fatalf("refused open: %+v", refused)
	}
	read := find(evs, func(e *Event) bool {
		return e.File != nil && e.File.Operation == contract.FileOpPermission && e.File.Path == "/e05-scratch/readable" && e.File.Access == "read"
	})
	if read == nil || read.File.Result != contract.FileResultAllowed || read.File.Mode != "-rw-r--r--" {
		t.Fatalf("permission check: %+v", read)
	}
	exit := find(evs, func(e *Event) bool { return e.Exit != nil && e.Exit.Process.ExecID == refused.File.Process.ExecID })
	if exit == nil || exit.Exit.Status == nil || *exit.Exit.Status != 1 {
		t.Fatalf("refused cat exit: %+v", exit)
	}
}

func TestSocketEventsArePreNAT(t *testing.T) {
	evs := clientEvents(loadFixture(t))
	conn := find(evs, func(e *Event) bool {
		return e.Socket != nil && e.Socket.Semantics == contract.SocketConnectAttempt && e.Socket.RemotePort == 80
	})
	if conn == nil || conn.Socket.RemoteAddr != "10.96.55.68" || conn.Socket.Direction != "outbound" || conn.Socket.Cookie == "" || conn.Socket.Family != "inet" {
		t.Fatalf("connect to the Service: %+v", conn)
	}
	closed := find(evs, func(e *Event) bool {
		return e.Socket != nil && e.Socket.Semantics == contract.SocketClose && e.Socket.Cookie == conn.Socket.Cookie
	})
	if closed == nil {
		t.Fatal("no close for the completed connection")
	}
	failed := find(evs, func(e *Event) bool { return e.Socket != nil && e.Socket.RemoteAddr == "10.96.255.254" })
	if failed == nil || failed.Socket.Semantics != contract.SocketConnectAttempt {
		t.Fatalf("unreachable connect attempt: %+v", failed)
	}
	if find(evs, func(e *Event) bool {
		return e.Socket != nil && e.Socket.Semantics == contract.SocketClose && e.Socket.Cookie == failed.Socket.Cookie
	}) != nil {
		t.Fatal("the fixture now shows a close for the failed connect; revisit the outcome source")
	}
}

// The accept fixture is real e05-conv output of the sensor's own loopback
// probe: an accepted connection, then the listener's next non-blocking
// accept returning no socket (Tetragon reports AF_UNSPEC, "invalid IP").
func TestAcceptWithoutASocketIsNoEvent(t *testing.T) {
	data, err := os.ReadFile("testdata/kind-sensor-accept.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	ev, err := Parse([]byte(lines[0]))
	if err != nil || ev.Socket == nil || ev.Socket.Semantics != contract.SocketAccept || ev.Socket.Family != "inet" || ev.Socket.LocalAddr != "127.0.0.1" || ev.Socket.Direction != "inbound" {
		t.Fatalf("accepted connection: %+v %v", ev, err)
	}
	// Tetragon times the accept's return probe at the call's entry.
	if !ev.TimeIsCallEntry {
		t.Fatal("an accept's time is not marked as its call entry")
	}
	if _, err := Parse([]byte(lines[1])); !errors.Is(err, ErrIgnored) {
		t.Fatalf("an accept that returned no socket: %v", err)
	}
}

// The rename fixture is real e05-conv output of three renames in the
// client's scratch directory: two the kernel performed and one it refused
// with EACCES (into a 0555 directory). security_path_rename returned 0 for
// all three: its return is the security decision, not the rename's
// outcome, so the outcome is unknown; the names are the container view.
func TestRenameIsAnAttemptWithoutOutcome(t *testing.T) {
	data, err := os.ReadFile("testdata/kind-worker-rename.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	want := [][2]string{{"/e05-scratch/rn-src", "/e05-scratch/rn-dst"}, {"/e05-scratch/locked", "/e05-scratch/locked-moved"}, {"/e05-scratch/rn-dst", "/e05-scratch/ro/x"}}
	for i, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		ev, err := Parse([]byte(line))
		if err != nil {
			t.Fatalf("rename %d: %v", i, err)
		}
		f := ev.File
		if f == nil || f.Operation != contract.FileOpRename || f.Path != want[i][0] || f.NewPath != want[i][1] || f.Result != contract.FileResultUnknown || f.PathKind != "kernel_resolved" {
			t.Fatalf("rename %d: %+v", i, f)
		}
		if strings.Contains(f.Path+f.NewPath, "/var/lib/") {
			t.Fatalf("a host-side path reached the record: %s -> %s", f.Path, f.NewPath)
		}
	}
}

func TestRuntimeHelpersAndScannedProcesses(t *testing.T) {
	all := loadFixture(t)
	evs := clientEvents(all)
	runc := find(evs, func(e *Event) bool { return e.Exec != nil && e.Exec.Process.Binary == "/proc/self/fd/6" })
	if runc == nil || !runc.Exec.RuntimeHelper {
		t.Fatalf("runc init: %+v", runc)
	}
	hook := find(evs, func(e *Event) bool {
		return e.Exec != nil && e.Exec.Process.Binary == "/kind/bin/mount-product-files.sh"
	})
	if hook == nil || !hook.Exec.RuntimeHelper {
		t.Fatalf("OCI hook: %+v", hook)
	}
	work := find(evs, func(e *Event) bool { return e.Exec != nil && e.Exec.Process.Binary == "/bin/cat" })
	if work.Exec.RuntimeHelper {
		t.Fatal("a workload process was classified as a runtime helper")
	}
	scanned := find(all, func(e *Event) bool { return e.Exec != nil && e.Exec.Acquisition == contract.AcquireProcScan })
	if scanned == nil {
		t.Fatal("no procFS-acquired process in the fixture")
	}
}

func TestParseRejectsGarbageAndIgnoresUnknownTypes(t *testing.T) {
	if _, err := Parse([]byte("not json")); err == nil || errors.Is(err, ErrIgnored) {
		t.Fatalf("garbage: %v", err)
	}
	if _, err := Parse([]byte(`{"node_name":"n","time":"2026-10-29T15:50:00Z","process_loader":{}}`)); !errors.Is(err, ErrIgnored) {
		t.Fatalf("unknown type: %v", err)
	}
	ev, err := Parse([]byte(`{"node_name":"n","time":"2026-10-29T15:50:00Z","rate_limit_info":{"number_of_dropped_process_events":"42"}}`))
	if err != nil || ev.Lost != 42 {
		t.Fatalf("rate limit info: %+v %v", ev, err)
	}
}

func FuzzParse(f *testing.F) {
	data, err := os.ReadFile("testdata/kind-worker.jsonl")
	if err != nil {
		f.Fatal(err)
	}
	for i, line := range strings.Split(string(data), "\n") {
		if i%9 == 0 && line != "" {
			f.Add([]byte(line))
		}
	}
	for _, file := range []string{"testdata/kind-sensor-accept.jsonl", "testdata/kind-worker-rename.jsonl"} {
		data, err := os.ReadFile(file)
		if err != nil {
			f.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			f.Add([]byte(line))
		}
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		ev, err := Parse(line)
		if err != nil {
			return
		}
		n := 0
		for _, set := range []bool{ev.Exec != nil, ev.Exit != nil, ev.File != nil, ev.Socket != nil, ev.Kind == contract.SensorGap} {
			if set {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("event maps to %d payloads: %+v", n, ev)
		}
	})
}
