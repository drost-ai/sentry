package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/discovery"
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
	// startup is how many HTTP attempts after a recreation the application
	// still resets (it publishes its port before it listens); -1: never
	// answers.
	startup, attempts int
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
		e.attempts = 0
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
	oldAnswers := appAnswersFunc
	appAnswersFunc = func(_ *Profile, b string) error {
		e.attempts++
		if !contains(e.app, b) {
			return errors.New("connection refused")
		}
		if e.startup < 0 || e.attempts <= e.startup {
			return errors.New("connection reset by peer")
		}
		return nil
	}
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
	t.Cleanup(func() {
		recreateAppServiceFunc, appBindingsFunc, composeProjectRun, appAnswersFunc = oldRecreate, oldBindings, oldRun, oldAnswers
	})
	return e
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// TestMain keeps every test in this package off the real Docker engine
// for application service recreation; tests that look at it install
// their own fake.
func TestMain(m *testing.M) {
	e := &fakeEngine{listen: "0.0.0.0:8443"}
	recreateAppServiceFunc = func(p *Profile, _ bytesWriter) error { e.app = e.declared(p); return nil }
	appBindingsFunc = func(*Profile) ([]string, error) { return e.app, nil }
	appAnswersFunc = func(*Profile, string) error { return nil }
	hostEligibilityFunc = func(context.Context) (*discovery.Eligibility, error) {
		return &discovery.Eligibility{Status: discovery.StatusEligibleUnqualified, Platform: "linux-amd64", Reasons: []string{}}, nil
	}
	ComposeConfigFunc = fixtureComposeConfig
	// No unit test reaches the engine's networks (an installation named
	// like a test fixture may exist on the developer's engine).
	edgeNetworkFunc = func(args ...string) ([]byte, error) {
		if args[1] == "inspect" {
			return []byte("Error: No such network"), errors.New("exit status 1")
		}
		return nil, nil
	}
	os.Exit(m.Run())
}

var (
	portLines     = regexp.MustCompile(`(?m)^\s*(ports:|- "?(127\.0\.0\.1|0\.0\.0\.0):\d+:\d+"?)\s*\n`)
	serviceLine   = regexp.MustCompile(`(?m)^  ([A-Za-z0-9][A-Za-z0-9_.-]*):\s*$`)
	interpolation = regexp.MustCompile(`\$\{(\w+)(:-([^}]*))?\}`)
)

// fixtureComposeConfig stands in for docker compose config: every service
// of the files, with their published ports and, as its resolved
// configuration, the files' text interpolated from the environment and
// the project's .env file (the environment wins, as in Compose).
func fixtureComposeConfig(workingDir, _ string, files []string) (map[string]any, error) {
	dotenv := map[string]string{}
	if data, err := os.ReadFile(filepath.Join(workingDir, ".env")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				dotenv[k] = v
			}
		}
	}
	services := map[string]any{}
	var text strings.Builder
	var ports []any
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		text.Write(data)
		for _, m := range serviceLine.FindAllStringSubmatch(string(data), -1) {
			services[m[1]] = map[string]any{}
		}
		for _, m := range portEntry.FindAllStringSubmatch(string(data), -1) {
			ports = append(ports, map[string]any{"target": float64(3000), "published": m[2], "host_ip": m[1], "protocol": "tcp"})
		}
	}
	resolved := interpolation.ReplaceAllStringFunc(text.String(), func(ref string) string {
		m := interpolation.FindStringSubmatch(ref)
		if v, ok := os.LookupEnv(m[1]); ok {
			return v
		}
		if v, ok := dotenv[m[1]]; ok {
			return v
		}
		return m[3]
	})
	for name := range services {
		svc := map[string]any{"image": name, "x-resolved": portLines.ReplaceAllString(resolved, "")}
		if len(ports) > 0 {
			svc["ports"] = ports
		}
		services[name] = svc
	}
	return map[string]any{"services": services}, nil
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

// E04-A14/A16 (CPR-04): a change to what docker compose up would apply to
// the application, through .env or an inherited variable and not through
// its Compose files, invalidates both the installation plan and the
// application change plan; the plans show digests, never the values; a
// fresh review then succeeds.
func TestApplicationEnvironmentDriftInvalidatesThePlans(t *testing.T) {
	path := writeCustomerProfile(t, func(m map[string]any) {
		app := m["application"].(map[string]any)
		compose := app["compose_files"].([]string)[0]
		os.WriteFile(compose, []byte("services:\n  gitea:\n    image: gitea\n    environment:\n      - LOG_LEVEL=${LOG_LEVEL:-info}\n      - API_TOKEN=${API_TOKEN}\n    ports:\n      - \"127.0.0.1:3000:3000\"\n"), 0o644)
		os.WriteFile(filepath.Join(filepath.Dir(compose), ".env"), []byte("LOG_LEVEL=info\nAPI_TOKEN=s3cret-token-value\n"), 0o600)
	})
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	dotenv := filepath.Join(p.Customer.Application.WorkingDir, ".env")
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	change, err := PlanAppChange(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range [][]byte{renderJSON(plan), renderJSON(change)} {
		if bytes.Contains(out, []byte("s3cret-token-value")) || bytes.Contains(out, []byte("LOG_LEVEL=info")) {
			t.Fatal("a plan shows a resolved value")
		}
	}
	if change.Inputs["dotenv"] == "absent" || plan.Artifacts["app-resolved-service"] == "" {
		t.Fatalf("inputs not bound: %v %v", change.Inputs, plan.Artifacts)
	}
	cp, _ := LoadCheckpoints(p)
	drift := func(what string) {
		t.Helper()
		if _, err := requireCustomerPlan(p, plan, cp); !errors.Is(err, ErrPlanDrift) {
			t.Fatalf("%s: installation plan still accepted (%v)", what, err)
		}
		before, _ := os.ReadFile(p.Customer.Application.ComposeFiles[0])
		if err := ApplyAppChange(p, change, io.Discard); err == nil || !strings.Contains(err.Error(), "review a fresh plan") {
			t.Fatalf("%s: application change applied: %v", what, err)
		}
		if after, _ := os.ReadFile(p.Customer.Application.ComposeFiles[0]); !bytes.Equal(before, after) {
			t.Fatalf("%s: a refused change wrote the application's file", what)
		}
	}

	os.WriteFile(dotenv, []byte("LOG_LEVEL=warn\nAPI_TOKEN=s3cret-token-value\n"), 0o600)
	drift(".env value changed")
	os.WriteFile(dotenv, []byte("LOG_LEVEL=info\nAPI_TOKEN=s3cret-token-value\n"), 0o600)
	if _, err := requireCustomerPlan(p, plan, cp); err != nil {
		t.Fatalf("restored .env: %v", err)
	}
	t.Setenv("LOG_LEVEL", "debug")
	drift("inherited variable")

	// A fresh review under the new inputs applies.
	plan2, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := requireCustomerPlan(p, plan2, cp); err != nil {
		t.Fatal(err)
	}
	change2, err := PlanAppChange(p)
	if err != nil {
		t.Fatal(err)
	}
	if change2.Digest == change.Digest {
		t.Fatal("the fresh change plan has the old digest")
	}
	if err := ApplyAppChange(p, change2, io.Discard); err != nil {
		t.Fatal(err)
	}
}

// A revert is complete only when the application answers HTTP on its
// restored bindings, not when its port is merely published (Linux run 5:
// a check right after the revert met ntfy still starting behind its
// published port). A slow start is waited for; an application that never
// answers leaves the revert incomplete and repeatable.
func TestRevertWaitsUntilTheApplicationAnswers(t *testing.T) {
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

	e.startup = -1
	wait := appAnswerWait
	appAnswerWait = time.Second
	t.Cleanup(func() { appAnswerWait = wait })
	if err := RevertCutover(p, io.Discard); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Fatalf("revert with an application that never answers: %v", err)
	}
	if cp, _ := LoadCheckpoints(p); cp.Phase != PhaseReverting {
		t.Fatalf("phase %s", cp.Phase)
	}
	e.startup = 3 // resets three times after its recreation, then answers
	if err := RevertCutover(p, io.Discard); err != nil {
		t.Fatal(err)
	}
	if cp, _ := LoadCheckpoints(p); cp.Phase != PhaseReverted || e.attempts <= 3 {
		t.Fatalf("phase %s after %d attempts", cp.Phase, e.attempts)
	}
	if !sameFiles(readAll(t, files), before) {
		t.Fatal("files not restored")
	}
}

// A40: prepare checks the host against the contract before it changes
// anything. An undersized (ineligible) host is refused for a first
// installation with discovery's reasons, before any step, image or
// application change; an existing installation is warned and continues.
func TestPrepareRefusesAnIneligibleHostBeforeAnyChange(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	old := hostEligibilityFunc
	hostEligibilityFunc = func(context.Context) (*discovery.Eligibility, error) {
		return &discovery.Eligibility{Status: discovery.StatusIneligible, Platform: "linux-amd64",
			Reasons: []string{"1 CPUs available to Docker; the preview needs 2", "9.8 GiB free under /var/lib/docker; the preview needs 20"}}, nil
	}
	t.Cleanup(func() { hostEligibilityFunc = old })
	var calls []string
	oldRun := composeProjectRun
	composeProjectRun = func(project, _ string, _ io.Writer, args ...string) error {
		calls = append(calls, project)
		return nil
	}
	t.Cleanup(func() { composeProjectRun = oldRun })
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(p.Customer.Application.ComposeFiles[0])
	err = Prepare(p, plan, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "not eligible") || !strings.Contains(err.Error(), "1 CPUs available") || !strings.Contains(err.Error(), "Nothing was changed") {
		t.Fatalf("prepare on an undersized host: %v", err)
	}
	cp, _ := LoadCheckpoints(p)
	if len(cp.Steps) != 0 || len(calls) != 0 || cp.Phase != PhasePlanned {
		t.Fatalf("something ran: steps %v compose %v phase %s", cp.Steps, calls, cp.Phase)
	}
	if after, _ := os.ReadFile(p.Customer.Application.ComposeFiles[0]); !bytes.Equal(before, after) {
		t.Fatal("the application's file changed")
	}
	// An existing installation is warned, not stopped.
	var out bytes.Buffer
	if err := p.hostPreflight(&Checkpoints{Release: &AppliedRelease{Version: "0.4.0-test.1"}}, &out); err != nil || !strings.Contains(out.String(), "no longer eligible") {
		t.Fatalf("existing installation: %v %q", err, out.String())
	}
}

// The runtime and edge networks are created by prepare (the edge network
// with the profile's subnet) with stable labels, reused when present (the
// edge subnet checked), joined by the projects as external, and removed by
// remove after the projects.
func TestNetworksAreCreatedOnceAndExternalToTheProjects(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	var creates []string
	existing := map[string]string{}
	old := edgeNetworkFunc
	edgeNetworkFunc = func(args ...string) ([]byte, error) {
		name := args[len(args)-1]
		switch args[1] {
		case "inspect":
			sub, ok := existing[name]
			if !ok {
				return []byte("Error: No such network"), errors.New("exit status 1")
			}
			return []byte(sub + " "), nil
		case "create":
			creates = append(creates, strings.Join(args, " "))
			existing[name] = "172.30.0.0/16" // Docker's pool when no subnet is given
			for i, a := range args {
				if a == "--subnet" {
					existing[name] = args[i+1]
				}
			}
		}
		return nil, nil
	}
	t.Cleanup(func() { edgeNetworkFunc = old })
	if detail, err := p.ensureNetworks(); err != nil || strings.Count(detail, "created") != 2 {
		t.Fatalf("first prepare: %q %v", detail, err)
	}
	all := strings.Join(creates, "\n")
	for _, want := range []string{"--subnet " + p.Customer.FrontDoor.Subnet, "ai.drost.sentry.component=runtime-network", "ai.drost.sentry.component=edge-network", "com.docker.compose.network=edge", "com.docker.compose.network=runtime"} {
		if !strings.Contains(all, want) {
			t.Fatalf("creates lack %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "ai.drost.sentry.release") {
		t.Fatal("a network carries a release label")
	}
	if detail, err := p.ensureNetworks(); err != nil || strings.Count(detail, "present") != 2 || len(creates) != 2 {
		t.Fatalf("again: %q %v (%d creates)", detail, err, len(creates))
	}
	existing[p.edgeNetworkName()] = "10.99.0.0/28"
	if _, err := p.ensureNetworks(); err == nil || !strings.Contains(err.Error(), "front_door.subnet") {
		t.Fatalf("another subnet: %v", err)
	}
	type manifest struct {
		Networks map[string]struct {
			External bool              `json:"external"`
			Labels   map[string]string `json:"labels"`
		} `json:"networks"`
	}
	rt, err := renderCustomerRuntime(p)
	if err != nil {
		t.Fatal(err)
	}
	var m manifest
	json.Unmarshal(rt, &m)
	if !m.Networks["runtime"].External || !m.Networks["edge"].External {
		t.Fatalf("runtime project networks %+v", m.Networks)
	}
	for _, cutover := range []bool{false, true} {
		e, err := renderCustomerEdge(p, cutover)
		if err != nil {
			t.Fatal(err)
		}
		m = manifest{}
		json.Unmarshal(e, &m)
		if !m.Networks["edge"].External {
			t.Fatalf("edge project networks %+v", m.Networks)
		}
	}
}

// A manifest an earlier release wrote (the runtime and edge networks owned,
// with a release label) is rewritten before Compose runs it: only those two
// network entries become external; the application and client networks,
// services and everything else stay as they were; a current manifest is
// left byte for byte.
func TestExternalizeNetworksRewritesOnlyOldNetworkEntries(t *testing.T) {
	dir := t.TempDir()
	old := `{"name":"drost-sentry-shop-edge","services":{"frontdoor":{"image":"x","labels":{"ai.drost.sentry.release":"0.4.0-rc.15"}}},` +
		`"networks":{"edge":{"name":"drost-sentry-shop-edge","ipam":{"config":[{"subnet":"10.213.92.0/28"}]},"labels":{"ai.drost.sentry.release":"0.4.0-rc.15"}},` +
		`"runtime":{"name":"drost-sentry-shop-runtime","labels":{"ai.drost.sentry.release":"0.4.0-rc.15"}},` +
		`"app":{"name":"shop_default","external":true},"other":{"name":"customer-net"}}}`
	f := filepath.Join(dir, "compose.json")
	os.WriteFile(f, []byte(old), 0o600)
	if err := externalizeNetworks(f); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	data, _ := os.ReadFile(f)
	json.Unmarshal(data, &m)
	nets := m["networks"].(map[string]any)
	for _, k := range []string{"edge", "runtime"} {
		d := nets[k].(map[string]any)
		if d["external"] != true || len(d) != 2 {
			t.Fatalf("%s: %v", k, d)
		}
	}
	if nets["app"].(map[string]any)["external"] != true || nets["other"].(map[string]any)["external"] != nil {
		t.Fatalf("other networks changed: %v", nets)
	}
	if svc := m["services"].(map[string]any)["frontdoor"].(map[string]any); svc["labels"].(map[string]any)["ai.drost.sentry.release"] != "0.4.0-rc.15" {
		t.Fatal("a service changed")
	}
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	current, _ := renderCustomerEdge(p, false)
	g := filepath.Join(dir, "current.json")
	os.WriteFile(g, current, 0o600)
	externalizeNetworks(g)
	if after, _ := os.ReadFile(g); !bytes.Equal(after, current) {
		t.Fatal("a current manifest was rewritten")
	}
}
