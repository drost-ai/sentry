//go:build retentionreplay

package retention

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
	"github.com/jackc/pgx/v5"
)

// This tool deliberately operates on a mutable diagnostic copy. It offers no
// capture traffic and cannot qualify sustained capacity, reserve or deadlines.
func TestRetainedSelectionDiagnostic(t *testing.T) {
	path := os.Getenv("SENTRY_RETAINED_SELECTION_CONFIG")
	if path == "" {
		t.Skip("requires an owner-created diagnostic copy")
	}
	var cfg struct {
		State, Key, DSNFile, Socket, Schema, Target, Report, Marker string
		Rounds                                                      int
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	marker, err := os.ReadFile(cfg.Marker)
	if err != nil || !strings.Contains(string(marker), "VERIFIED_FORENSIC_ARCHIVE") {
		t.Fatal("diagnostic copy lacks preserved-source marker")
	}
	for _, p := range []string{cfg.State, cfg.Key, cfg.DSNFile, cfg.Socket, cfg.Report, cfg.Marker} {
		if !strings.HasPrefix(filepath.Clean(p), "/work/") {
			t.Fatal("diagnostic path outside mounted copy")
		}
	}
	if cfg.Rounds < 1 || cfg.Rounds > 32 {
		t.Fatal("diagnostic round bound")
	}
	secret, err := os.ReadFile(cfg.DSNFile)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pgx.ParseConfig(strings.TrimSpace(string(secret)))
	if err != nil {
		t.Fatal("private DSN cannot be parsed")
	}
	u := url.URL{Scheme: "postgresql", User: url.UserPassword(parsed.User, parsed.Password), Path: "/" + parsed.Database}
	q := url.Values{}
	q.Set("host", cfg.Socket)
	q.Set("port", "5432")
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Minute)
	defer cancel()
	db, err := pgcat.Open(ctx, pgcat.Options{DSN: u.String(), Schema: cfg.Schema, Owner: "owner-diagnostic-copy", AllowInsecureLocal: true, MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Options{Dir: cfg.State, KeyFile: cfg.Key, Catalog: db, Installation: "local-test", ProtectedConsumers: []string{"detector"}})
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	defer st.Close()
	var pol *contract.RetentionPolicy
	if err := st.View(func(tx *store.Tx) error { var err error; pol, err = policyOf(tx, cfg.Target); return err }); err != nil || pol == nil {
		t.Fatal("diagnostic target policy missing", err)
	}
	svc := New(st, &Archive{Bucket: pol.Scope.ArchiveBucket, Prefix: pol.Scope.ArchivePrefix}, nil)
	replaySetWarm(svc, os.Getenv("SENTRY_RETAINED_SELECTION_WARM") == "1")
	lease, err := work.Acquire(st, LeaseName, "owner-diagnostic-copy", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var probes []int64
	var probeErr error
	probeCtx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(125 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-probeCtx.Done():
				return
			case <-ticker.C:
			}
			began := time.Now()
			err := st.Update(func(tx *store.Tx) error { _, err := policyOf(tx, cfg.Target); return err })
			mu.Lock()
			if len(probes) < 4096 {
				probes = append(probes, time.Since(began).Nanoseconds())
			}
			if err != nil {
				probeErr = err
			}
			mu.Unlock()
		}
	}()
	type point struct {
		Round      int    `json:"round"`
		Phase      string `json:"phase"`
		Index      string `json:"index"`
		ElapsedNS  int64  `json:"elapsed_ns"`
		HoldNS     int64  `json:"hold_ns"`
		Raw        uint64 `json:"raw_expired"`
		Derived    uint64 `json:"derived_expired"`
		Writes     uint64 `json:"writes"`
		Full       bool   `json:"full"`
		Batch      int    `json:"batch"`
		Error      string `json:"error,omitempty"`
		AtOffsetNS int64  `json:"at_offset_ns"`
	}
	var points []point
	budget := 240 * time.Second
	if v, err := strconv.Atoi(os.Getenv("SENTRY_RETAINED_SELECTION_SECONDS")); err == nil && v > 0 && v <= 600 {
		budget = time.Duration(v) * time.Second
	}
	defer func() { stop(); wg.Wait() }()
	started := time.Now()
	var loopErr string
loop:
	for round := 0; time.Since(started) < budget; round++ {
		for _, phase := range []string{KindRaw, KindDerived} {
			seconds := pol.RawSeconds
			if phase == KindDerived {
				seconds = pol.DerivedSeconds
			}
			cut := st.Now().Add(-time.Duration(seconds) * time.Second)
			for _, index := range recordIndexes {
				before := svc.Stats()
				began := time.Now()
				full, err := svc.planPhase(lease, pol, phase, index, cut)
				after := svc.Stats()
				pt := point{Round: round, Phase: phase, Index: index, ElapsedNS: time.Since(began).Nanoseconds(), HoldNS: int64(after.WriterTime - before.WriterTime),
					Raw: after.RawExpired - before.RawExpired, Derived: after.DerivedExpired - before.DerivedExpired, Writes: after.Writes - before.Writes, Full: full, Batch: replayBatch(before, phase), AtOffsetNS: began.Sub(started).Nanoseconds()}
				if err != nil {
					pt.Error, loopErr = err.Error(), err.Error()
					points = append(points, pt)
					break loop
				}
				points = append(points, pt)
				// The observed runtime interleaves many cheap retention updates.
				for i := 0; i < 24; i++ {
					if err := svc.update(func(*store.Tx) error { return nil }); err != nil {
						loopErr = err.Error()
						break loop
					}
				}
			}
		}
	}
	wall := time.Since(started)
	final := svc.Stats()
	stop()
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	sort.Slice(probes, func(i, j int) bool { return probes[i] < probes[j] })
	var maxProbe, p95 int64
	if len(probes) > 0 {
		maxProbe = probes[len(probes)-1]
		p95 = probes[int(float64(len(probes)-1)*.95)]
	}
	probeFailure := ""
	if probeErr != nil {
		probeFailure = probeErr.Error()
	}
	result := map[string]any{"status": "DIAGNOSTIC_COMPLETE_NOT_CAPACITY_ACCEPTANCE", "points": points, "wall_ns": wall.Nanoseconds(), "final_stats": final, "loop_error": loopErr, "probe_error": probeFailure, "warm": replayWarm(svc), "writer_admission_probes": len(probes), "writer_probe_p95_ns": p95, "writer_probe_max_ns": maxProbe, "scope": "Copied aged catalog; selection and cheap transaction sequence only. No capture offers, full public API/read/audit path, reserve or sustained timing acceptance. Database and archive originals preserved in verified forensic archive."}
	f, err := os.OpenFile(cfg.Report, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err = enc.Encode(result); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Log("diagnostic admission probes", len(probes), "p95ns", strconv.FormatInt(p95, 10), "maxns", fmt.Sprint(maxProbe))
}
