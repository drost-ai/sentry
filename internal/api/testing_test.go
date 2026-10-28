package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type harness struct {
	t          *testing.T
	dir        string
	keyFile    string
	clock      *fakeClock
	store      *store.Store
	auth       *auth.Service
	server     *Server
	http       *httptest.Server
	logs       *syncBuffer
	adminToken string
	remoteAddr string
	frontDoors map[string]*FrontDoorTrust
	logID      string
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	root := t.TempDir()
	h := &harness{t: t, dir: filepath.Join(root, "state"), keyFile: filepath.Join(root, "platform.key"), clock: &fakeClock{now: time.Date(2026, 10, 24, 20, 0, 0, 0, time.UTC)}}
	os.Mkdir(h.dir, 0o700)
	if _, err := seal.GenerateKeyFile(h.keyFile, "test"); err != nil {
		t.Fatal(err)
	}
	h.adminToken, _ = auth.NewToken(contract.RoleAdmin)
	h.start()
	t.Cleanup(h.stop)
	return h
}

func (h *harness) start() {
	t := h.t
	st, err := store.Open(store.Options{Dir: h.dir, KeyFile: h.keyFile, Installation: "local-test", Clock: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	h.store = st
	h.auth = auth.New(st)
	if _, err := h.auth.BootstrapAdmin(auth.TokenDigest(h.adminToken), false); err != nil {
		t.Fatal(err)
	}
	h.logs = &syncBuffer{}
	h.server = New(Options{Store: st, Auth: h.auth, Logger: slog.New(slog.NewJSONHandler(h.logs, nil)), FrontDoors: h.frontDoors})
	registerExtra(h)
	h.http = httptest.NewServer(h.server.Handler())
}

// registerExtra lets later tickets' tests add handlers to the harness.
var registerExtra = func(*harness) {}

func (h *harness) stop() {
	if h.http != nil {
		h.http.Close()
		h.http = nil
	}
	if h.store != nil {
		h.store.Close()
		h.store = nil
	}
}

func (h *harness) restart() {
	h.stop()
	h.start()
}

type response struct {
	status int
	body   []byte
	header http.Header
}

func (r response) errorCode() contract.ErrorCode {
	var e contract.ErrorBody
	json.Unmarshal(r.body, &e)
	return e.Error.Code
}

func (r response) decode(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %s: %v", r.body, err)
	}
}

func (h *harness) do(method, path, token string, body any) response {
	h.t.Helper()
	var reader io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		reader = bytes.NewReader(b)
	case string:
		reader = strings.NewReader(b)
	default:
		data, _ := json.Marshal(b)
		reader = bytes.NewReader(data)
	}
	req := httptest.NewRequest(method, path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if h.remoteAddr != "" {
		req.RemoteAddr = h.remoteAddr
	} else {
		req.RemoteAddr = "127.0.0.1:40000"
	}
	rec := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(rec, req)
	return response{status: rec.Code, body: rec.Body.Bytes(), header: rec.Header()}
}

// createPrincipal creates a principal through the admin API.
func (h *harness) createPrincipal(name, role, target, producer string) contract.IssuedCredential {
	h.t.Helper()
	r := h.do("POST", "/v1/admin/principals", h.adminToken, contract.CreatePrincipalRequest{Name: name, Role: role, Target: target, Producer: producer})
	if r.status != 201 {
		h.t.Fatalf("create principal %s: %d %s\nlogs: %s", name, r.status, r.body, h.logs.String())
	}
	var issued contract.IssuedCredential
	r.decode(h.t, &issued)
	return issued
}

func defaultConstraints() contract.GrantConstraints {
	return contract.GrantConstraints{
		MaxDurationSeconds: 3600, MaxConcurrentActions: 3, MaxActionsPerHour: 30, MaxImpactFraction: 0.25,
		OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 6,
	}
}

func (h *harness) grant(spec contract.GrantSpec) contract.Grant {
	h.t.Helper()
	r := h.do("POST", "/v1/admin/grants", h.adminToken, spec)
	if r.status != 201 {
		h.t.Fatalf("create grant: %d %s", r.status, r.body)
	}
	var g contract.Grant
	r.decode(h.t, &g)
	return g
}
