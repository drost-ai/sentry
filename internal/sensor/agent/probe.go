package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/sensor/tetragon"
)

// ProbeArg is the argument the agent binary is re-executed with as the
// process probe; it exits immediately.
const ProbeArg = "drost-sentry-probe"

func shortHash(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

// probes induces, every interval, one known event per kernel plane from the
// agent's own container: an exec of itself, an open of a file in the probe
// directory and a loopback connection. A plane is verified when the
// collector's export delivers that exact event back (probeEvent).
func (a *Agent) probes(ctx context.Context) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		a.mu.Lock()
		a.probePort = ln.Addr().(*net.TCPAddr).Port
		a.mu.Unlock()
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}
	// The process probe re-executes the agent binary, which exits at once
	// on ProbeArg. Only the real sentry-sensor binary is re-executed (any
	// other host, a test binary for one, would run itself again), unless a
	// probe command is configured.
	var probe []string
	if len(a.cfg.ProbeCommand) > 0 {
		probe = append(append([]string(nil), a.cfg.ProbeCommand...), ProbeArg, a.probeNonce)
	} else if self, err := os.Executable(); err == nil && filepath.Base(self) == "sentry-sensor" {
		probe = []string{self, ProbeArg, a.probeNonce}
	}
	tick := time.NewTicker(a.cfg.probeInterval())
	defer tick.Stop()
	for {
		if len(probe) > 0 {
			cmd := exec.CommandContext(ctx, probe[0], probe[1:]...)
			cmd.Run()
		}
		if a.cfg.ProbeDir != "" {
			p := filepath.Join(a.cfg.ProbeDir, "probe-"+a.probeNonce)
			if os.WriteFile(p, []byte("probe\n"), 0o600) == nil {
				if f, err := os.Open(p); err == nil {
					f.Close()
				}
			}
		}
		if a.probePort != 0 {
			if c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(a.probePort), time.Second); err == nil {
				c.Close()
			}
		}
		if a.cfg.CRI != nil && a.selfPodUID != "" {
			// The log probe: a line of the agent's own container log, read
			// back through the runtime's log file.
			a.log.Info(ProbeArg + " " + a.probeNonce)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// probeEvent recognizes the agent's own probe events and records the
// plane as verified; probe events are never published as target records.
func (a *Agent) probeEvent(ev *tetragon.Event, observed time.Time) bool {
	plane := ""
	switch {
	case ev.Exec != nil && bytes.Contains(ev.Exec.Argv, []byte(ProbeArg+" "+a.probeNonce)):
		plane = contract.PlaneProcess
	case ev.Exit != nil:
		return false
	case ev.File != nil && strings.Contains(ev.File.Path, "probe-"+a.probeNonce):
		plane = contract.PlaneFile
	case ev.Socket != nil && ev.Socket.RemoteAddr == "127.0.0.1" && a.probePort != 0 && int(ev.Socket.RemotePort) == a.probePort:
		plane = contract.PlaneFlow
	}
	if plane == "" {
		return false
	}
	a.mu.Lock()
	if observed.After(a.stats[plane].probeAt) {
		a.stats[plane].probeAt = observed
	}
	a.mu.Unlock()
	return true
}
