package gateway

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// IngressReceiptConfig authenticates attempt receipts from a retained
// ingress. secret_file holds the shared secret (owner-only, at least 32
// characters); required records a missing receipt as missing.
type IngressReceiptConfig struct {
	SecretFile string `json:"secret_file"`
	Required   bool   `json:"required"`
}

// EndpointStats count snapshot reloads.
type EndpointStats struct {
	Reloads      atomic.Int64
	ReloadErrors atomic.Int64
}

// endpointFile serves the current endpoint snapshot from a file and picks
// up a replaced file (checked at most once a second). A replacement that
// fails to load or validate is refused; the previous snapshot stays in use.
// Each snapshot is immutable: an attempt records the revision it used.
type endpointFile struct {
	path, target  string
	allowNonLocal bool
	log           *slog.Logger
	stats         *EndpointStats
	mu            sync.Mutex
	snap          *contract.EndpointSnapshot
	mod           time.Time
	lastCheck     time.Time
}

func loadEndpointFile(path, target string, allowNonLocal bool, log *slog.Logger, stats *EndpointStats) (*endpointFile, error) {
	f := &endpointFile{path: path, target: target, allowNonLocal: allowNonLocal, log: log, stats: stats}
	snap, mod, err := f.load()
	if err != nil {
		return nil, err
	}
	f.snap, f.mod, f.lastCheck = snap, mod, time.Now()
	return f, nil
}

func (f *endpointFile) load() (*contract.EndpointSnapshot, time.Time, error) {
	info, err := os.Stat(f.path)
	if err != nil {
		return nil, time.Time{}, err
	}
	data, err := os.ReadFile(f.path)
	if err != nil {
		return nil, time.Time{}, err
	}
	var snap contract.EndpointSnapshot
	if err := contract.DecodeBytes(data, &snap); err != nil {
		return nil, time.Time{}, fmt.Errorf("endpoint snapshot: %v", err)
	}
	if snap.Target != f.target {
		return nil, time.Time{}, fmt.Errorf("endpoint snapshot is for target %s", snap.Target)
	}
	for _, e := range snap.Endpoints {
		host, _, _ := net.SplitHostPort(e.Address)
		if !f.allowNonLocal && !isLoopbackHost(host) {
			return nil, time.Time{}, fmt.Errorf("endpoint %s is not a loopback address (allow_non_loopback_upstream is for isolated container networks)", e.ID)
		}
	}
	return &snap, info.ModTime(), nil
}

// Current returns the snapshot in force.
func (f *endpointFile) Current() *contract.EndpointSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.lastCheck) >= time.Second {
		f.lastCheck = time.Now()
		if info, err := os.Stat(f.path); err == nil && !info.ModTime().Equal(f.mod) {
			snap, mod, err := f.load()
			switch {
			case err != nil:
				f.mod = info.ModTime()
				f.stats.ReloadErrors.Add(1)
				f.log.Error("endpoint snapshot reload refused; the previous snapshot stays in use", "error", err.Error())
			case snap.Revision <= f.snap.Revision:
				f.mod = mod
				f.stats.ReloadErrors.Add(1)
				f.log.Error("endpoint snapshot reload refused: revision did not increase", "revision", snap.Revision)
			default:
				f.snap, f.mod = snap, mod
				f.stats.Reloads.Add(1)
				f.log.Info("endpoint snapshot reloaded", "revision", snap.Revision)
			}
		}
	}
	return f.snap
}

func readSecret(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("secret file must not be accessible by group or other users")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimSpace(data)
	if len(data) < 32 {
		return nil, errors.New("secret must be at least 32 characters")
	}
	return data, nil
}
