package localctl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This fixture uses a real listener shared by separate installer processes.
// Its route and retained data survive a process exiting at an effect boundary.
type captureFixtureEffects struct {
	root, endpoint, crash string
}

func (f captureFixtureEffects) path(name string) string {
	return filepath.Join(f.root, name)
}

func (f captureFixtureEffects) write(name, value string) error {
	return writeFile(f.path(name), []byte(value), 0600, true)
}

func (f captureFixtureEffects) exists(name string) bool {
	_, err := os.Stat(f.path(name))
	return err == nil
}

func (f captureFixtureEffects) probe(ctx context.Context, path string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.endpoint+path, nil)
	if err != nil {
		return "", err
	}
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fixture returned status %d", resp.StatusCode)
	}
	return string(raw), nil
}

func (f captureFixtureEffects) observe(ctx context.Context, c captureTransition) (captureObservedState, error) {
	route, err := f.probe(ctx, "/route")
	return captureObservedState{PlacementSHA256: c.BindingSHA256,
		ObservingPlanSHA256: c.Binding.ObservingPlanSHA256, ObservingRoute: route == "observing",
		CaptureRoute: route == "capture", StagedReady: f.exists("staged"), CaptureReceiptVerified: f.exists("receipt"),
		CaptureEvidenceRetained: f.exists("preserved")}, err
}

func (f captureFixtureEffects) stage(ctx context.Context, _ captureTransition) error {
	if route, err := f.probe(ctx, "/route"); err != nil || route != "observing" {
		return errors.New("staging interrupted the observing route")
	}
	if err := f.write("staged", "platform"); err != nil {
		return err
	}
	if f.crash == "stage" {
		os.Exit(91)
	}
	return nil
}

func (f captureFixtureEffects) switchRoute(ctx context.Context, _ captureTransition) error {
	if err := f.write("route", "capture"); err != nil {
		return err
	}
	if f.crash == "route" {
		os.Exit(91)
	}
	if id, err := f.probe(ctx, "/exchange"); err != nil || id != "fixture-receipt" {
		return errors.New("capture path did not return the independently readable receipt")
	}
	if err := f.write("receipt", "fixture-receipt"); err != nil {
		return err
	}
	if f.crash == "receipt" {
		os.Exit(91)
	}
	return nil
}

func (f captureFixtureEffects) restoreObserver(_ context.Context, _ captureTransition) error {
	if err := f.write("route", "observing"); err != nil {
		return err
	}
	if f.crash == "restore" {
		os.Exit(91)
	}
	return nil
}

func (f captureFixtureEffects) verifyPreservedEvidence(_ context.Context, _ captureTransition) error {
	for name, want := range map[string]string{"queued": "queued exchange", "observer": "observation data"} {
		data, err := os.ReadFile(f.path(name))
		if err != nil || string(data) != want {
			return errors.New("a retained fixture record changed during rollback")
		}
	}
	return f.write("preserved", "verified")
}

func fixtureCaptureReview() captureTransition {
	binding := capturePlacementBinding{PlanSHA256: strings.Repeat("1", 64), ObservingPlanSHA256: strings.Repeat("2", 64),
		ReleaseSHA256: strings.Repeat("3", 64), DockerDaemon: "fixture-engine"}
	return captureTransition{Format: captureTransitionFormat, Installation: "fixture", Phase: captureStageIntent, Binding: binding,
		BindingSHA256: sha256Hex(renderJSON(binding)), ReportSHA256: strings.Repeat("4", 64), ReviewSHA256: strings.Repeat("5", 64)}
}

func TestCaptureTransitionWorkerProcess(t *testing.T) {
	root := os.Getenv("SENTRY_TEST_CAPTURE_ROOT")
	if root == "" {
		t.Skip("invoked by the external capture process fixture")
	}
	f := captureFixtureEffects{root: root, endpoint: os.Getenv("SENTRY_TEST_CAPTURE_ENDPOINT"), crash: os.Getenv("SENTRY_TEST_CAPTURE_CRASH")}
	reviewed := fixtureCaptureReview()
	unlock, err := lockProfileOperation(&Profile{StateDir: root})
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	err = executeCaptureTransition(t.Context(), Layout{Root: root}, reviewed, os.Getenv("SENTRY_TEST_CAPTURE_ROLLBACK") == "yes", f)
	if err != nil {
		t.Fatal(err)
	}
}

func TestCaptureExecutorReopensAfterActualProcessExit(t *testing.T) {
	for _, tc := range []struct {
		crash string
		phase capturePhase
		route string
	}{
		{"stage", captureStageIntent, "capture"},
		{"route", captureSwitchIntent, "observing"},
		{"receipt", captureSwitchIntent, "capture"},
		{"restore", captureRollback, "observing"},
	} {
		t.Run(tc.crash, func(t *testing.T) {
			f := captureFixtureEffects{root: t.TempDir()}
			for name, value := range map[string]string{"route": "observing", "queued": "queued exchange", "observer": "observation data"} {
				if err := f.write(name, value); err != nil {
					t.Fatal(err)
				}
			}
			serverFixture := f
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				route, err := os.ReadFile(serverFixture.path("route"))
				if err != nil {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				switch r.URL.Path {
				case "/route":
					w.Write(route)
				case "/exchange":
					if bytes.Equal(route, []byte("capture")) {
						if err := serverFixture.write("committed", "fixture-receipt"); err != nil {
							w.WriteHeader(http.StatusInternalServerError)
							return
						}
						io.WriteString(w, "fixture-receipt")
						return
					}
					w.WriteHeader(http.StatusConflict)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(srv.Close)
			f.endpoint = srv.URL
			run := func(crash string, rollback bool, exit int, message string) {
				t.Helper()
				cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCaptureTransitionWorkerProcess$")
				explicit := "no"
				if rollback {
					explicit = "yes"
				}
				cmd.Env = append(os.Environ(), "SENTRY_TEST_CAPTURE_ROOT="+f.root, "SENTRY_TEST_CAPTURE_ENDPOINT="+srv.URL,
					"SENTRY_TEST_CAPTURE_CRASH="+crash, "SENTRY_TEST_CAPTURE_ROLLBACK="+explicit)
				out, err := cmd.CombinedOutput()
				if exit == 0 && err != nil {
					t.Fatalf("worker returned %v: %s", err, out)
				}
				if exit != 0 {
					var killed *exec.ExitError
					if !errors.As(err, &killed) || killed.ExitCode() != exit || !strings.Contains(string(out), message) {
						t.Fatalf("worker should exit %d containing %q: %v: %s", exit, message, err, out)
					}
				}
			}
			if tc.crash == "restore" {
				run("", false, 0, "")
				run(tc.crash, true, 91, "")
			} else {
				run(tc.crash, false, 91, "")
			}
			c, err := loadCaptureTransition(Layout{Root: f.root}, "fixture")
			if err != nil || c == nil || c.Phase != tc.phase {
				t.Fatalf("worker exit did not leave phase %s: %+v, %v", tc.phase, c, err)
			}
			if tc.crash == "route" {
				run("", false, 1, "capture activation rolled back")
			} else {
				run("", tc.crash == "restore", 0, "")
			}
			if route, err := f.probe(t.Context(), "/route"); err != nil || route != tc.route {
				t.Fatalf("active response after reopen: %q, %v", route, err)
			}
			if tc.crash != "route" && !f.exists("committed") || !f.exists("queued") || !f.exists("observer") {
				t.Fatal("route recovery lost staged data")
			}
		})
	}
}
