package localctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// pidRecord identifies a process drostctl started.
type pidRecord struct {
	Identity  *processIdentity `json:"process_identity,omitempty"`
	Name      string           `json:"name"`
	PID       int              `json:"pid"`
	Binary    string           `json:"binary"`
	BinarySHA string           `json:"binary_sha256"`
	Args      []string         `json:"args"`
	StartedAt time.Time        `json:"started_at"`
}

func pidPath(l Layout, name string) string { return filepath.Join(l.Run, name+".pid") }

func readPid(l Layout, name string) (*pidRecord, error) {
	data, err := os.ReadFile(pidPath(l, name))
	if err != nil {
		return nil, err
	}
	var r pidRecord
	return &r, json.Unmarshal(data, &r)
}

// alive reports whether the recorded process still runs and is the one
// drostctl started: the PID must exist and its command line must contain the
// recorded binary path and arguments. A recycled PID is never signaled.
func (r *pidRecord) alive() bool {
	if r == nil || r.PID <= 0 {
		return false
	}
	if err := syscall.Kill(r.PID, 0); err != nil {
		return false
	}
	out, err := exec.Command("ps", "-ww", "-o", "command=", "-p", fmt.Sprint(r.PID)).Output()
	if err != nil {
		return false
	}
	cmd := strings.TrimSpace(string(out))
	return strings.Contains(cmd, r.Binary) && strings.Contains(cmd, strings.Join(r.Args, " "))
}

// ProcessStatus is one component's state.
type ProcessStatus struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
	PID     int    `json:"pid,omitempty"`
	Uptime  string `json:"uptime,omitempty"`
	Drift   string `json:"drift,omitempty"`
}

func startProcess(p *Profile, pp PlannedProcess, out ioWriter) (bool, error) {
	if pp.Name == "platform" {
		if err := p.guardNativePlatformStart(pp.Binary); err != nil {
			return false, err
		}
	}
	l := p.Layout()
	if rec, err := readPid(l, pp.Name); err == nil {
		if rec.Identity != nil {
			actual, err := probeProcessIdentity(rec.PID)
			if err == nil {
				if !processIdentityMatches(rec.Identity, actual) {
					return false, errUnverifiableProcess
				}
				fmt.Fprintf(out, "  %s already running (pid %d)\n", pp.Name, rec.PID)
				return false, nil
			}
			if !errors.Is(err, os.ErrNotExist) {
				return false, fmt.Errorf("%w: %v", errUnverifiableProcess, err)
			}
		} else if rec.alive() {
			fmt.Fprintf(out, "  %s already running (pid %d)\n", pp.Name, rec.PID)
			return false, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	for _, addr := range pp.Listen {
		if conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			conn.Close()
			return false, fmt.Errorf("%s: %s is already in use by a process drostctl does not own; nothing was started", pp.Name, addr)
		}
	}
	logFile, err := os.OpenFile(filepath.Join(l.Logs, pp.Name+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return false, err
	}
	defer logFile.Close()
	execPath := pp.Binary
	if pp.Name == "platform" {
		execPath, err = p.startPlatformArtifact()
		if err != nil {
			return false, err
		}
	}
	cmd := exec.Command(execPath, pp.Args...)
	cmd.Args[0] = pp.Binary // stable logical argv; executable image is the pinned FD/inode
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.Dir = l.Root
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + l.Root, "NO_PROXY=*"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return false, err
	}
	sha, _ := fileDigest(pp.Binary)
	rec := pidRecord{Name: pp.Name, PID: cmd.Process.Pid, Binary: pp.Binary, BinarySHA: sha, Args: pp.Args, StartedAt: time.Now().UTC()}
	identity, identityErr := probeProcessIdentity(cmd.Process.Pid)
	if identityErr == nil {
		rec.Identity = identity
		rec.BinarySHA = identity.SHA256
	} else if runtime.GOOS == "linux" {
		// This direct child has not been Waited/reaped, so its PID cannot be
		// reused. Refuse owned startup rather than save an unverifiable record.
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return false, fmt.Errorf("%w: capturing owned startup: %v", errUnverifiableProcess, identityErr)
	}
	if err := writeFile(pidPath(l, pp.Name), renderJSON(rec), 0o600, true); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return false, err
	}
	go cmd.Wait() // reap if drostctl outlives the child
	deadline := time.Now().Add(15 * time.Second)
	for _, addr := range pp.Listen {
		for {
			conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
			if err == nil {
				conn.Close()
				break
			}
			if time.Now().After(deadline) {
				return true, fmt.Errorf("%s did not start listening on %s; see %s", pp.Name, addr, filepath.Join(l.Logs, pp.Name+".log"))
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	fmt.Fprintf(out, "  started %s (pid %d)\n", pp.Name, rec.PID)
	if pp.Name == "platform" {
		if err := p.finishNativeBootstrap(); err != nil {
			return true, err
		}
	}
	return true, nil
}

type ioWriter interface {
	Write([]byte) (int, error)
}

// stopProcess sends SIGTERM to an owned, verified process and waits; it
// escalates to SIGKILL only for that same verified process.
func stopProcess(l Layout, name string, out ioWriter) error {
	rec, err := readPid(l, name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if rec.Identity != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if err := stopVerifiedProcess(ctx, rec); err != nil {
			return err
		}
		fmt.Fprintf(out, "  stopped %s (verified instance %d)\n", name, rec.PID)
		return os.Remove(pidPath(l, name))
	}
	if !rec.alive() {
		os.Remove(pidPath(l, name))
		fmt.Fprintf(out, "  %s not running\n", name)
		return nil
	}
	syscall.Kill(rec.PID, syscall.SIGTERM)
	deadline := time.Now().Add(15 * time.Second)
	for rec.alive() && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if rec.alive() {
		syscall.Kill(rec.PID, syscall.SIGKILL)
		fmt.Fprintf(out, "  %s did not exit after SIGTERM; sent SIGKILL to pid %d\n", name, rec.PID)
	} else {
		fmt.Fprintf(out, "  stopped %s (pid %d)\n", name, rec.PID)
	}
	return os.Remove(pidPath(l, name))
}

// nativeStatus reports each component and binary drift.
func nativeStatus(p *Profile, owned *Owned) []ProcessStatus {
	l := p.Layout()
	var out []ProcessStatus
	names := []string{"platform", "fixture", "gateway"}
	for _, pp := range p.edgeProcesses() {
		names = append(names, pp.Name)
	}
	for _, name := range names {
		st := ProcessStatus{Name: name}
		if rec, err := readPid(l, name); err == nil && rec.alive() {
			st.Running, st.PID, st.Uptime = true, rec.PID, time.Since(rec.StartedAt).Round(time.Second).String()
			if cur, err := fileDigest(rec.Binary); err == nil && cur != rec.BinarySHA {
				st.Drift = "binary changed on disk since this process started; restart to run the new build"
			}
		}
		out = append(out, st)
	}
	return out
}
