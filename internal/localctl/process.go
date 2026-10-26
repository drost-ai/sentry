package localctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// pidRecord identifies a process drostctl started.
type pidRecord struct {
	Name      string    `json:"name"`
	PID       int       `json:"pid"`
	Binary    string    `json:"binary"`
	BinarySHA string    `json:"binary_sha256"`
	Args      []string  `json:"args"`
	StartedAt time.Time `json:"started_at"`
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
	l := p.Layout()
	if rec, err := readPid(l, pp.Name); err == nil && rec.alive() {
		fmt.Fprintf(out, "  %s already running (pid %d)\n", pp.Name, rec.PID)
		return false, nil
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
	cmd := exec.Command(pp.Binary, pp.Args...)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.Dir = l.Root
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + l.Root, "NO_PROXY=*"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return false, err
	}
	sha, _ := fileDigest(pp.Binary)
	rec := pidRecord{Name: pp.Name, PID: cmd.Process.Pid, Binary: pp.Binary, BinarySHA: sha, Args: pp.Args, StartedAt: time.Now().UTC()}
	if err := writeFile(pidPath(l, pp.Name), renderJSON(rec), 0o600, true); err != nil {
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
