package localctl

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// fakeEngine stands in for Docker in application change tests: the
// application service publishes the bindings its Compose files declare
// when it is recreated, and the front door's client listener and the
// application cannot hold the same host port.
type fakeEngine struct {
	listen       string   // the front door's client listener
	listenerOpen bool     // the client listener is bound
	app          []string // bindings the application's container publishes
	recreateErr  error
	calls        []string
}

var portEntry = regexp.MustCompile(`"?(127\.0\.0\.1|0\.0\.0\.0):(\d+):\d+"?`)

func (e *fakeEngine) declared(p *Profile) []string {
	var out []string
	for _, f := range p.Customer.Application.ComposeFiles {
		data, _ := os.ReadFile(f)
		for _, m := range portEntry.FindAllStringSubmatch(string(data), -1) {
			out = append(out, m[1]+":"+m[2])
		}
	}
	return out
}

func (e *fakeEngine) conflict(bindings []string) bool {
	for _, b := range bindings {
		if listenerCovers(e.listen, b) || listenerCovers(b, e.listen) {
			return true
		}
	}
	return false
}

func installFakeEngine(t *testing.T, listen string, p *Profile) *fakeEngine {
	t.Helper()
	e := &fakeEngine{listen: listen}
	if p != nil {
		e.app = e.declared(p)
	}
	oldRecreate, oldBindings, oldRun := recreateAppServiceFunc, appBindingsFunc, composeProjectRun
	recreateAppServiceFunc = func(p *Profile, _ bytesWriter) error {
		e.calls = append(e.calls, "app-recreate")
		if e.recreateErr != nil {
			e.app = nil
			return e.recreateErr
		}
		want := e.declared(p)
		if e.listenerOpen && e.conflict(want) {
			e.app = nil // created, not started
			return fmt.Errorf("Bind for %s failed: port is already allocated", want[0])
		}
		e.app = want
		return nil
	}
	appBindingsFunc = func(*Profile) ([]string, error) { return append([]string(nil), e.app...), nil }
	composeProjectRun = func(project, manifest string, _ io.Writer, args ...string) error {
		if !strings.Contains(project, "-edge") {
			return nil
		}
		if strings.Contains(manifest, "cutover") {
			e.calls = append(e.calls, "listener-open")
			if e.conflict(e.app) {
				return errors.New("port is already allocated")
			}
			e.listenerOpen = true
			return nil
		}
		e.calls = append(e.calls, "listener-close")
		e.listenerOpen = false
		return nil
	}
	t.Cleanup(func() { recreateAppServiceFunc, appBindingsFunc, composeProjectRun = oldRecreate, oldBindings, oldRun })
	return e
}

// TestMain keeps every test in this package off the real Docker engine
// for application service recreation; tests that look at it install
// their own fake.
func TestMain(m *testing.M) {
	e := &fakeEngine{listen: "0.0.0.0:8443"}
	recreateAppServiceFunc = func(p *Profile, _ bytesWriter) error { e.app = e.declared(p); return nil }
	appBindingsFunc = func(*Profile) ([]string, error) { return e.app, nil }
	os.Exit(m.Run())
}

// composeFromFiles models docker compose config for the fixture: the
// service's published ports are the entries of every file.
func composeFromFiles(t *testing.T) {
	t.Helper()
	old := ComposeConfigFunc
	ComposeConfigFunc = func(_, _ string, files []string) (map[string]any, error) {
		var ports []any
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			for _, m := range portEntry.FindAllStringSubmatch(string(data), -1) {
				ports = append(ports, map[string]any{"target": float64(3000), "published": m[2], "host_ip": m[1], "protocol": "tcp"})
			}
		}
		svc := map[string]any{"image": "gitea"}
		if len(ports) > 0 {
			svc["ports"] = ports
		}
		return map[string]any{"services": map[string]any{"gitea": svc}}, nil
	}
	t.Cleanup(func() { ComposeConfigFunc = old })
}

// twoFileProfile is the customer fixture with the application's port
// published from a base file and an override file.
func twoFileProfile(t *testing.T, listen string) (*Profile, []string) {
	t.Helper()
	var files []string
	path := writeCustomerProfile(t, func(m map[string]any) {
		app := m["application"].(map[string]any)
		base := app["compose_files"].([]string)[0]
		override := filepath.Join(filepath.Dir(base), "app-compose.override.yaml")
		os.WriteFile(override, []byte("services:\n  gitea:\n    environment:\n      - GITEA_X=1\n    ports:\n      - \"127.0.0.1:3001:3000\"\n"), 0o644)
		app["compose_files"] = []string{base, override}
		files = []string{base, override}
		if listen != "" {
			m["front_door"].(map[string]any)["listen"] = listen
		}
	})
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	return p, files
}

func readAll(t *testing.T, files []string) [][]byte {
	t.Helper()
	var out [][]byte
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, data)
	}
	return out
}

func sameFiles(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// E04-A15/A16/A19 (CPR-02): the change is journaled with its preimages
// before the first file is written, so a failure at any point after that
// is reverted completely, files and published bindings, and a failure
// before it leaves everything unchanged.
func TestAppChangeFailureAtEachBoundaryIsRevertible(t *testing.T) {
	boundaries := []struct {
		name    string
		block   func(p *Profile, files []string) string // a path made a directory so the write there fails
		recErr  bool
		changes bool // the failure comes after a customer file was written
	}{
		{"backup", func(p *Profile, files []string) string {
			return filepath.Join(p.Layout().appChangeDir(), "2-"+filepath.Base(files[1])+".")
		}, false, false},
		{"journal-intent", func(p *Profile, _ []string) string { return p.Layout().appChangeJournalFile() + ".tmp" }, false, false},
		{"second-file", func(_ *Profile, files []string) string { return files[1] + ".tmp" }, false, true},
		{"service-recreation", nil, true, true},
		{"applied-record", func(p *Profile, _ []string) string { return p.Layout().appChangeAppliedFile() + ".tmp" }, false, true},
	}
	for _, b := range boundaries {
		t.Run(b.name, func(t *testing.T) {
			composeFromFiles(t)
			p, files := twoFileProfile(t, "")
			e := installFakeEngine(t, p.Customer.FrontDoor.Listen, p)
			before, bindings := readAll(t, files), append([]string(nil), e.app...)
			approved, err := PlanAppChange(p)
			if err != nil {
				t.Fatal(err)
			}
			os.MkdirAll(p.Layout().appChangeDir(), 0o700)
			if b.block != nil {
				blocked := b.block(p, files)
				if b.name == "backup" {
					// The backup name carries the preimage digest prefix.
					blocked += approved.Files[1].BeforeSHA256[:12] + ".orig"
				}
				if err := os.MkdirAll(blocked, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.RemoveAll(blocked) })
			}
			if b.recErr {
				e.recreateErr = errors.New("container failed to start")
			}
			if err := ApplyAppChange(p, approved, io.Discard); err == nil {
				t.Fatal("the injected failure was not reported")
			}
			if changed := !sameFiles(readAll(t, files), before); changed != b.changes {
				t.Fatalf("customer files changed=%v, want %v", changed, b.changes)
			}
			e.recreateErr = nil
			if err := RevertAppChange(p, io.Discard); err != nil {
				t.Fatal(err)
			}
			if !sameFiles(readAll(t, files), before) {
				t.Fatal("files not restored")
			}
			if !sameStrings(e.app, bindings) {
				t.Fatalf("published %v, before the change %v", e.app, bindings)
			}
			if j, _ := loadAppJournal(p.Layout()); j != nil {
				t.Fatalf("journal still pending after a complete revert: %s", j.State)
			}
		})
	}
}

// A revert whose service recreation fails after the files were restored
// is not reported complete; repeating it recreates the service although
// the files already hold their preimage.
func TestRevertRetryRecreatesTheServiceAfterFilesWereRestored(t *testing.T) {
	composeFromFiles(t)
	p, files := twoFileProfile(t, "")
	e := installFakeEngine(t, p.Customer.FrontDoor.Listen, p)
	before, bindings := readAll(t, files), append([]string(nil), e.app...)
	approved, err := PlanAppChange(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyAppChange(p, approved, io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(e.app) != 0 {
		t.Fatalf("still published after the change: %v", e.app)
	}
	e.recreateErr = errors.New("container failed to start")
	if err := RevertAppChange(p, io.Discard); err == nil {
		t.Fatal("revert reported complete without the service")
	}
	if !sameFiles(readAll(t, files), before) {
		t.Fatal("files not restored by the first attempt")
	}
	if j, _ := loadAppJournal(p.Layout()); j == nil {
		t.Fatal("journal dropped before the revert completed")
	}
	e.recreateErr = nil
	e.calls = nil
	if err := RevertAppChange(p, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !sameStrings(e.app, bindings) || len(e.calls) != 1 || e.calls[0] != "app-recreate" {
		t.Fatalf("retry: published %v, calls %v", e.app, e.calls)
	}
}

// E04-A19/A23 (CPR-03): when the front door's client listener took the
// application's former port, a revert closes the listener before the
// application takes its port back; if the application cannot be
// restored, the listener reopens (clients keep the Sentry path), the
// phase stays reverting and the revert can be repeated. With different
// ports the application is restored first and the listener closed after.
func TestRevertCutoverOrderAndRetry(t *testing.T) {
	cases := []struct {
		name, listen string
		order        []string
	}{
		{"same-port", "127.0.0.1:3000", []string{"listener-close", "app-recreate"}},
		{"same-port-wildcard-listener", "0.0.0.0:3001", []string{"listener-close", "app-recreate"}},
		{"different-port", "127.0.0.1:8443", []string{"app-recreate", "listener-close"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			composeFromFiles(t)
			p, files := twoFileProfile(t, c.listen)
			e := installFakeEngine(t, c.listen, p)
			before, bindings := readAll(t, files), append([]string(nil), e.app...)
			approved, err := PlanAppChange(p)
			if err != nil {
				t.Fatal(err)
			}
			// Cutover order: with a conflict the application releases the
			// port first.
			if err := ApplyAppChange(p, approved, io.Discard); err != nil {
				t.Fatal(err)
			}
			if err := composeProjectRun(p.edgeComposeProject(), edgeComposeFile(p.Layout(), true), io.Discard); err != nil {
				t.Fatal(err)
			}
			cp := &Checkpoints{Format: CheckpointsFormat, Installation: p.Installation, Phase: PhaseCutover, CutoverDone: true}
			if err := cp.save(p); err != nil {
				t.Fatal(err)
			}
			j, _ := loadAppJournal(p.Layout())
			if j.ListenerConflict != (c.order[0] == "listener-close") {
				t.Fatalf("listener conflict recorded %v", j.ListenerConflict)
			}

			// A failing application restoration: not complete, and with a
			// conflict the listener serves clients again.
			e.calls, e.recreateErr = nil, errors.New("container failed to start")
			if err := RevertCutover(p, io.Discard); err == nil {
				t.Fatal("revert reported complete")
			}
			cp, _ = LoadCheckpoints(p)
			if cp.Phase != PhaseReverting || cp.CutoverDone != e.listenerOpen || !e.listenerOpen {
				t.Fatalf("after a failed revert: phase %s cutover_done %v listener %v (calls %v)", cp.Phase, cp.CutoverDone, e.listenerOpen, e.calls)
			}
			if _, err := PlanAppChange(p); err == nil {
				// Prepare and cutover wait for the revert.
				if err := Cutover(p, &Plan{}, CutoverOptions{Manual: true}, io.Discard); err == nil || !strings.Contains(err.Error(), "revert") {
					t.Fatalf("cutover during an incomplete revert: %v", err)
				}
			}

			// Repeated: complete, in the right order.
			e.calls, e.recreateErr = nil, nil
			if err := RevertCutover(p, io.Discard); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(e.calls, ","); got != strings.Join(c.order, ",") {
				t.Fatalf("order %s, want %s", got, strings.Join(c.order, ","))
			}
			cp, _ = LoadCheckpoints(p)
			if cp.Phase != PhaseReverted || cp.CutoverDone || e.listenerOpen {
				t.Fatalf("after the revert: phase %s cutover_done %v listener %v", cp.Phase, cp.CutoverDone, e.listenerOpen)
			}
			if !sameFiles(readAll(t, files), before) || !sameStrings(e.app, bindings) {
				t.Fatalf("not restored: published %v", e.app)
			}
			if err := RevertCutover(p, io.Discard); err == nil || !strings.Contains(err.Error(), "no cutover") {
				t.Fatalf("revert after a complete revert: %v", err)
			}
		})
	}
}

// RemoveCustomer with -restore-application completes an incomplete revert.
func TestRemoveCompletesAnIncompleteRevert(t *testing.T) {
	composeFromFiles(t)
	p, files := twoFileProfile(t, "127.0.0.1:3000")
	e := installFakeEngine(t, "127.0.0.1:3000", p)
	before := readAll(t, files)
	approved, _ := PlanAppChange(p)
	if err := ApplyAppChange(p, approved, io.Discard); err != nil {
		t.Fatal(err)
	}
	composeProjectRun(p.edgeComposeProject(), edgeComposeFile(p.Layout(), true), io.Discard)
	(&Checkpoints{Format: CheckpointsFormat, Installation: p.Installation, Phase: PhaseCutover, CutoverDone: true}).save(p)
	e.recreateErr = errors.New("container failed to start")
	RevertCutover(p, io.Discard)
	e.recreateErr = nil
	if err := RemoveCustomer(p, false, io.Discard); err == nil {
		t.Fatal("remove without -restore-application during an incomplete revert")
	}
	if err := RemoveCustomer(p, true, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !sameFiles(readAll(t, files), before) || len(e.app) != 2 {
		t.Fatalf("not restored: %v", e.app)
	}
}

// CPR-03: a former binding the front door's client listener took over is
// not an origin bypass; other former bindings are probed.
func TestFormerBindingsAndListenerCoverage(t *testing.T) {
	got := formerBindingAddrs([]string{`- "127.0.0.1:33180:80"`, "8080:80/tcp", "0.0.0.0:9000:80", "[::]:7:80"})
	want := []string{"127.0.0.1:33180", "127.0.0.1:8080", "127.0.0.1:9000"}
	if strings.Join(got[:3], ",") != strings.Join(want, ",") {
		t.Fatalf("addresses %v", got)
	}
	for _, c := range []struct {
		listen, addr string
		covers       bool
	}{
		{"127.0.0.1:33180", "127.0.0.1:33180", true},
		{"0.0.0.0:33180", "127.0.0.1:33180", true},
		{"127.0.0.1:8443", "127.0.0.1:33180", false},
		{"10.0.0.5:33180", "127.0.0.1:33180", false},
	} {
		if listenerCovers(c.listen, c.addr) != c.covers {
			t.Errorf("listener %s covers %s: want %v", c.listen, c.addr, c.covers)
		}
	}
}
