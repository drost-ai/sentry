package q01bench

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/jackc/pgx/v5"
)

// These observations cover the complete client call, including response-body
// consumption and decoding. Offsets use the monotonic clock, not wall time.
// Fixed labels deliberately omit credentials, request bodies, IDs and URLs.
type operatorSetupCall struct {
	Stage     string        `json:"stage"`
	Start     time.Duration `json:"start_ns"`
	Duration  time.Duration `json:"duration_ns"`
	Remaining time.Duration `json:"budget_before_ns"`
	Status    int           `json:"error_http_status,omitempty"`
	Deadline  bool          `json:"deadline_exceeded,omitempty"`
	Failed    bool          `json:"failed"`
}

type operatorSetupTrace struct {
	start time.Time
	calls []operatorSetupCall
}

func (s *operatorSetupTrace) call(ctx context.Context, stage string, fn func() error) error {
	start := time.Now()
	remaining := time.Duration(0)
	if deadline, ok := ctx.Deadline(); ok {
		remaining = max(0, deadline.Sub(start))
	}
	err := fn()
	entry := operatorSetupCall{Stage: stage, Start: start.Sub(s.start), Duration: time.Since(start), Remaining: remaining, Failed: err != nil, Deadline: errors.Is(err, context.DeadlineExceeded)}
	var apiErr *apiclient.Error
	if errors.As(err, &apiErr) {
		entry.Status = apiErr.Status
	}
	s.calls = append(s.calls, entry)
	return err
}

func (s *operatorSetupTrace) do(ctx context.Context, stage string, c *apiclient.Client, method, path string, in, out any) error {
	return s.call(ctx, stage, func() error { return c.Do(ctx, method, path, in, out) })
}

// Capture before stopLoad and test cleanup can replace the failing stacks.
// This uses no Store transaction. The independent SQL observer has one shared
// two-second connection/query/close budget and exports no statement text.
func (b *bench) operatorSetupFailure(dir string) error {
	var failures error
	write := func(name string, raw []byte) {
		failures = errors.Join(failures, os.WriteFile(filepath.Join(dir, name), raw, 0600))
	}
	stacks := make([]byte, 2<<20)
	n := runtime.Stack(stacks, true)
	write("operator-setup-failure-goroutines.txt", stacks[:n])
	if b.env == nil {
		return failures
	}
	for name, logs := range map[string]interface{ String() string }{"platform": b.env.PlatformLogs, "gateway": b.env.GatewayLogs} {
		if (name == "platform" && b.env.PlatformLogs == nil) || (name == "gateway" && b.env.GatewayLogs == nil) {
			continue
		}
		raw := []byte(logs.String())
		if len(raw) > 1<<20 {
			raw = raw[len(raw)-(1<<20):]
		}
		write("operator-setup-failure-"+name+".log", raw)
	}
	if writerdiag.Enabled() {
		raw, err := json.MarshalIndent(writerdiag.Take(), "", "  ")
		failures = errors.Join(failures, err)
		if err == nil {
			write("operator-setup-failure-writer.json", raw)
		}
	}
	if b.env.PG == nil || b.env.PGServer == nil {
		return failures
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := pgx.Connect(ctx, b.env.PGServer.SuperDSN(b.env.PG.Name))
	if err != nil {
		return errors.Join(failures, err)
	}
	defer c.Close(ctx)
	rows, err := c.Query(ctx, `SELECT pid, coalesce(state,''), coalesce(wait_event_type,''), coalesce(wait_event,''), coalesce(extract(epoch from (clock_timestamp()-xact_start)),0)::float8 FROM pg_stat_activity WHERE datname=current_database() ORDER BY pid LIMIT 128`)
	if err != nil {
		return errors.Join(failures, err)
	}
	defer rows.Close()
	type activity struct {
		PID                   int32
		State, WaitType, Wait string
		TransactionAgeSeconds float64
	}
	var out []activity
	for rows.Next() {
		var a activity
		if err := rows.Scan(&a.PID, &a.State, &a.WaitType, &a.Wait, &a.TransactionAgeSeconds); err != nil {
			return errors.Join(failures, err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(failures, err)
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err == nil {
		write("operator-setup-failure-postgresql.json", raw)
	}
	return errors.Join(failures, err)
}

// A transport may return headers immediately while the response body still
// blocks. The trace must measure Do's complete consumption, not RoundTrip.
func TestOperatorSetupTraceMeasuresBodyAndSharedExpiredBudget(t *testing.T) {
	bodyEntered := make(chan struct{})
	releaseBody := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(bodyEntered)
		<-releaseBody
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	trace := operatorSetupTrace{start: time.Now()}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := apiclient.New(server.URL, "secret-token", nil)
	done := make(chan error, 1)
	go func() {
		var out map[string]bool
		done <- trace.do(ctx, "principal_create", c, "GET", "/private-id?credential=secret-query", nil, &out)
	}()
	<-bodyEntered
	select {
	case err := <-done:
		t.Fatalf("call completed before body: %v", err)
	default:
	}
	close(releaseBody)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	if err := trace.do(expired, "first_hold_create", c, "POST", "/private-hold", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if len(trace.calls) != 2 || trace.calls[0].Failed || trace.calls[0].Duration <= 0 || trace.calls[1].Remaining != 0 || !trace.calls[1].Deadline || trace.calls[1].Start < trace.calls[0].Start+trace.calls[0].Duration {
		t.Fatalf("incorrect call boundaries: %+v", trace.calls)
	}
	raw, err := json.Marshal(trace.calls)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret-token", "private-id", "secret-query", "private-hold", server.URL} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("trace exposed request data %q", secret)
		}
	}
}

func TestOperatorSetupFailureCapturesBeforeCleanupWithPrivateFiles(t *testing.T) {
	dir := t.TempDir()
	if err := (&bench{}).operatorSetupFailure(dir); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "operator-setup-failure-goroutines.txt")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil || info.Mode().Perm() != 0600 || len(raw) == 0 || len(raw) > 2<<20 || !strings.Contains(string(raw), "operatorSetupFailure") {
		t.Fatalf("missing bounded private failure stack: %v", err)
	}
}

// Standard tests remove their fixture tree at cleanup. Preserve failure-only
// evidence outside it; actual benchmark directories already have a retention
// and sealing protocol. Print only the directory and sanitized call entries.
func operatorSetupFailureDirectory(dir string) (string, error) {
	if os.Getenv("SENTRY_Q01_BENCH") != "" {
		return dir, nil
	}
	return os.MkdirTemp("", "sentry-q01-operator-setup-failure-")
}

func retainOperatorSetupFailure(from, to string) error {
	var result error
	for _, name := range []string{"operator-setup.json", "operator-setup-failure-goroutines.txt", "operator-setup-failure-platform.log", "operator-setup-failure-gateway.log", "operator-setup-failure-writer.json", "operator-setup-failure-postgresql.json"} {
		raw, err := os.ReadFile(filepath.Join(from, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(to, name), raw, 0600)
		}
		result = errors.Join(result, err)
	}
	return result
}

func TestOperatorSetupFailureSurvivesFixtureCleanup(t *testing.T) {
	t.Setenv("SENTRY_Q01_BENCH", "")
	var fixture, retained string
	t.Run("fixture", func(t *testing.T) {
		fixture = t.TempDir()
		var err error
		retained, err = operatorSetupFailureDirectory(fixture)
		if err != nil {
			t.Fatal(err)
		}
		if err = (&bench{}).operatorSetupFailure(fixture); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(fixture, "operator-setup.json"), []byte(`{"complete":false}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err = retainOperatorSetupFailure(fixture, retained); err != nil {
			t.Fatal(err)
		}
	})
	defer os.RemoveAll(retained)
	if _, err := os.Stat(fixture); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fixture did not clean up", err)
	}
	for _, name := range []string{"operator-setup.json", "operator-setup-failure-goroutines.txt"} {
		info, err := os.Stat(filepath.Join(retained, name))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("lost private failure evidence", name, err)
		}
	}
	if info, err := os.Stat(retained); err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("failure directory permissions", err)
	}
}
