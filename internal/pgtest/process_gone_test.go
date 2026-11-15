package pgtest

import (
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// A killed child that nobody has waited for is a zombie: it still answers
// kill(pid, 0), but holds nothing. processGone reaps it and counts it gone
// (in a container a killed postmaster's children become this process's).
func TestProcessGoneCountsAZombieAsGone(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	if processGone(pid) {
		t.Fatal("a running process counted as gone")
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !processGone(pid) {
		if time.Now().After(deadline) {
			t.Fatal("a killed child was never counted as gone")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if syscall.Kill(pid, 0) == nil {
		t.Fatal("the zombie was not reaped")
	}
}
