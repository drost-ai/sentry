//go:build linux

package localctl

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func init() {
	if os.Getenv("SENTRY_TEST_OWNED_CHILD") == "1" {
		if path := os.Getenv("SENTRY_TEST_OWNED_READY"); path != "" {
			if err := os.WriteFile(path, []byte("ready"), 0600); err != nil {
				os.Exit(2)
			}
		}
		for {
			time.Sleep(time.Second)
		}
	}
}

func TestOwnedPlatformUsesBirthAndRunningImageAfterPathReplacement(t *testing.T) {
	root := t.TempDir()
	p := &Profile{Installation: "owned-test", Mode: ModeNative, StateDir: "state", path: filepath.Join(root, "profile.json")}
	if err := os.MkdirAll(p.Bins(), 0700); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(p.Bins(), "sentry-platform")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, data, 0700); err != nil {
		t.Fatal(err)
	}
	args := []string{"serve", "-config", filepath.Join(p.Layout().Config, "platform.json")}
	cmd := exec.Command(binary, args...)
	ready := filepath.Join(root, "child-ready")
	cmd.Env = append(os.Environ(), "SENTRY_TEST_OWNED_CHILD=1", "SENTRY_TEST_OWNED_READY="+ready)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	// Start's exec-pipe completion is not an application readiness witness.
	// Observe the child's own initialization before testing live identity.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("owned test child did not become ready")
		}
		time.Sleep(time.Millisecond)
	}
	identity, err := probeProcessIdentity(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	r := &pidRecord{Name: "platform", PID: cmd.Process.Pid, Binary: binary, BinarySHA: identity.SHA256, Args: args, Identity: identity}
	wrong := *r
	copyID := *identity
	copyID.Start = "other-birth"
	wrong.Identity = &copyID
	if err := stopVerifiedPlatform(context.Background(), p, &wrong); !errors.Is(err, errUnverifiableProcess) {
		t.Fatal("wrong birth retained stop authority", err)
	}
	if err := unix.Kill(cmd.Process.Pid, 0); err != nil {
		t.Fatal("refused ownership signaled child", err)
	}
	replacement := binary + ".next"
	if err := os.WriteFile(replacement, []byte("new artifact on disk"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, binary); err != nil {
		t.Fatal(err)
	}
	live, err := probeProcessIdentity(cmd.Process.Pid)
	if err != nil || !processIdentityMatches(identity, live) {
		t.Fatal("pathname replacement changed running image identity", err)
	}
	if err := stopVerifiedPlatform(context.Background(), p, r); err != nil {
		t.Fatal("verified pidfd stop failed", err)
	}
	kept, err := os.ReadFile(binary)
	if err != nil || string(kept) != "new artifact on disk" {
		t.Fatal("stop altered the candidate artifact", err)
	}
}
