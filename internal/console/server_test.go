package console

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func newTestServer(t *testing.T, hosts ...string) (*State, *httptest.Server) {
	t.Helper()
	state := NewState("demo-web", nil)
	srv := httptest.NewServer((&Server{State: state, AllowedHosts: hosts, Interval: 20 * time.Millisecond}).Handler())
	t.Cleanup(srv.Close)
	return state, srv
}

func get(t *testing.T, url, host string) *http.Response {
	t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestServerServesPageAndSnapshot(t *testing.T) {
	state, srv := newTestServer(t)
	state.Observe(observation("ev-a", time.Now(), contract.DispositionForwarded, 200, "198.51.100.23"))

	page := get(t, srv.URL+"/", "")
	body, _ := io.ReadAll(page.Body)
	if page.StatusCode != 200 || !strings.Contains(string(body), "<title>Drost Sentry</title>") {
		t.Fatalf("page: %d", page.StatusCode)
	}
	if csp := page.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
		t.Fatalf("content policy: %q", csp)
	}
	if page.Header.Get("X-Content-Type-Options") != "nosniff" || page.Header.Get("X-Frame-Options") != "DENY" || page.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("headers: %v", page.Header)
	}
	for _, name := range []string{"/app.js", "/pages.js", "/app.css", "/icon.svg"} {
		if r := get(t, srv.URL+name, ""); r.StatusCode != 200 {
			t.Fatalf("%s: %d", name, r.StatusCode)
		}
	}

	resp := get(t, srv.URL+"/api/snapshot", "")
	var snap Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatal(err)
	}
	if snap.Target != "demo-web" || snap.KPI.Total != 1 || len(snap.Buckets) != windowSeconds || len(snap.Requests) != 1 ||
		snap.Detections == nil || snap.Timeline == nil || snap.Controls == nil {
		t.Fatalf("snapshot: %+v", snap)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("snapshot may be cached: %v", resp.Header)
	}
}

func TestServerRefusesWritesAndForeignHosts(t *testing.T) {
	_, srv := newTestServer(t, "console.internal.example")
	for method, want := range map[string]int{"POST": http.StatusForbidden, "PUT": http.StatusMethodNotAllowed, "DELETE": http.StatusMethodNotAllowed, "PATCH": http.StatusMethodNotAllowed} {
		for _, path := range []string{"/api/snapshot", "/", "/api/controls/x/release"} {
			req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader("{}"))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Fatalf("%s %s: %d, want %d", method, path, resp.StatusCode, want)
			}
		}
	}
	// A page on another site that resolves its own name to loopback must
	// not be able to read the console (DNS rebinding).
	for host, want := range map[string]int{
		"attacker.example":            http.StatusMisdirectedRequest,
		"attacker.example:18090":      http.StatusMisdirectedRequest,
		"127.0.0.1.attacker.example":  http.StatusMisdirectedRequest,
		"localhost":                   200,
		"LOCALHOST:18090":             200,
		"127.0.0.1:18090":             200,
		"[::1]:18090":                 200,
		"console.internal.example":    200,
		"Console.Internal.Example:80": 200,
	} {
		for _, path := range []string{"/", "/api/snapshot"} {
			if resp := get(t, srv.URL+path, host); resp.StatusCode != want {
				t.Fatalf("host %q %s: %d, want %d", host, path, resp.StatusCode, want)
			}
		}
	}
}

func TestStreamPushesSnapshots(t *testing.T) {
	state, srv := newTestServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	lines := bufio.NewScanner(resp.Body)
	lines.Buffer(make([]byte, 0, 1<<20), 1<<20)
	next := func() Snapshot {
		t.Helper()
		event := ""
		for lines.Scan() {
			line := lines.Text()
			switch {
			case strings.HasPrefix(line, "event: "):
				event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				if event != "snapshot" {
					t.Fatalf("event %q", event)
				}
				var snap Snapshot
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &snap); err != nil {
					t.Fatal(err)
				}
				return snap
			}
		}
		t.Fatalf("stream ended: %v", lines.Err())
		return Snapshot{}
	}
	if first := next(); first.KPI.Total != 0 || first.Link.State != LinkConnecting {
		t.Fatalf("first snapshot: %+v", first)
	}
	state.SetLink(LinkLive, "")
	state.Observe(observation("ev-a", time.Now(), contract.DispositionForwarded, 200, "198.51.100.23"))
	for {
		if snap := next(); snap.KPI.Total == 1 && snap.Link.State == LinkLive {
			return
		}
	}
}

func TestLoopbackAddress(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:18090": true, "localhost:18090": true, "[::1]:18090": true,
		"0.0.0.0:18090": false, ":18090": false, "192.0.2.10:18090": false, "example.com:80": false, "127.0.0.1": false} {
		if got := LoopbackAddress(addr); got != want {
			t.Fatalf("LoopbackAddress(%q) = %v", addr, got)
		}
	}
}

// The page shows request lines written by attackers. It stays safe because
// the script only ever sets text, and the content policy allows no inline
// script or style; these checks keep both true.
func TestPageNeverBuildsMarkupFromData(t *testing.T) {
	for _, name := range []string{"app.js", "pages.js"} {
		script, err := fs.ReadFile(uiFiles, "ui/"+name)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute('style'", "setAttribute(\"style\"", ".srcdoc", "javascript:", "createContextualFragment", "DOMParser"} {
			if strings.Contains(string(script), banned) {
				t.Fatalf("%s uses %s", name, banned)
			}
		}
	}
	page, err := fs.ReadFile(uiFiles, "ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, banned := range []string{" style=", "<style", " onclick=", " onload=", " onerror=", "http://", "https://", "//fonts."} {
		if strings.Contains(html, banned) {
			t.Fatalf("index.html contains %q, which the content policy forbids or which loads from another site", banned)
		}
	}
	if strings.Count(html, "<script") != 2 || !strings.Contains(html, `<script src="app.js" defer></script>`) || !strings.Contains(html, `<script src="pages.js" defer></script>`) {
		t.Fatal("index.html must load exactly its two script files")
	}
	styles, err := fs.ReadFile(uiFiles, "ui/app.css")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(styles), "url(") || strings.Contains(string(styles), "@import") {
		t.Fatal("app.css must not load anything")
	}
}

// A stray control or separator character in a page file is invisible in
// review and can break the script in the browser, where no Go test runs it.
func TestPageFilesArePlainASCII(t *testing.T) {
	entries, err := fs.ReadDir(uiFiles, "ui")
	if err != nil || len(entries) != 5 {
		t.Fatalf("ui files: %v %v", entries, err)
	}
	for _, entry := range entries {
		data, err := fs.ReadFile(uiFiles, "ui/"+entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		for i, b := range data {
			if b != '\n' && (b < 0x20 || b > 0x7e) {
				t.Fatalf("%s: byte %#x at offset %d (line %d)", entry.Name(), b, i, 1+strings.Count(string(data[:i]), "\n"))
			}
		}
	}
}
