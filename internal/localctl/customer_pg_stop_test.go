package localctl

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/deps"
)

func managedStopProfile(t *testing.T) *Profile {
	t.Helper()
	p, err := LoadProfile(writeCustomerProfile(t, func(m map[string]any) {
		m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{
			"compose": true, "schema": "sentry", "runtime_role": "sentry_runtime",
		}}
	}))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestComposeOwnedPostgresHasItsOwnStopGrace(t *testing.T) {
	p := managedStopProfile(t)
	services, _ := p.composePostgresServices(composeService{}, mountSpec)
	if services["postgres"].StopGracePeriod != managedPostgresStopGrace.String() || services["postgres"].StopSignal != "SIGINT" ||
		services["catalog-migrate"].StopGracePeriod != "" || services["catalog-migrate"].StopSignal != "" {
		t.Fatal("PostgreSQL grace did not apply only to the managed PostgreSQL service")
	}
	var spec composeService
	if err := json.Unmarshal(renderJSON(services["postgres"]), &spec); err != nil || spec.StopGracePeriod == "" {
		t.Fatalf("normal Compose JSON lost managed PostgreSQL grace: %v", err)
	}
}

func TestCustomerStopRetainsNativeCleanManagedPostgresProof(t *testing.T) {
	for _, test := range []struct {
		name, stopState string
		initialRunning  bool
		forced          bool
		foreign         bool
		wrongSignal     bool
		transportError  bool
		wantErr         bool
		remove          bool
		changedProfile  bool
		manifestID      bool
		foreignImage    bool
		releaseAbsent   bool
	}{
		{name: "existing manifest without a grace or release archive", stopState: "shut down", initialRunning: true, releaseAbsent: true},
		{name: "retry after verified stopped on containerd", stopState: "shut down", manifestID: true},
		{name: "installed scope still owns postgres after profile edit", stopState: "shut down", initialRunning: true, changedProfile: true},
		{name: "forced exit keeps evidence", stopState: "shut down", initialRunning: true, forced: true, wantErr: true},
		{name: "remove retains original after forced exit", stopState: "shut down", initialRunning: true, forced: true, wantErr: true, remove: true},
		{name: "native control is still dirty", stopState: "in production", initialRunning: true, wantErr: true},
		{name: "foreign volume is untouched", stopState: "shut down", initialRunning: true, foreign: true, wantErr: true},
		{name: "consistent but foreign image is refused", stopState: "shut down", initialRunning: true, foreignImage: true, wantErr: true},
		{name: "wrong native signal is refused", stopState: "shut down", initialRunning: true, wrongSignal: true, wantErr: true},
		{name: "stop command error is not credited", stopState: "shut down", initialRunning: true, transportError: true, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := managedStopProfile(t)
			if test.changedProfile {
				p.Catalog = nil
			}
			if test.releaseAbsent {
				p.Customer.Release.Dir = filepath.Join(t.TempDir(), "absent-release")
			}
			locks, err := deps.Decode(deps.Builtin())
			if err != nil {
				t.Fatal(err)
			}
			component, stock, err := locks.Find("postgresql", "arm64")
			if err != nil {
				t.Fatal(err)
			}
			image, idOfImage := component.LocalReference(stock), stock.ConfigDigest
			if test.manifestID {
				idOfImage = stock.ManifestDigest
			}
			if test.foreignImage {
				image, idOfImage = "fixture/not-stock-postgres:17", "sha256:"+strings.Repeat("b", 64)
			}
			file := composeFile(p)
			if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, renderJSON(composeManifest{Name: p.composeProject(), Services: map[string]composeService{
				"postgres": {Image: image}, "gateway": {Image: "gateway"}, "platform": {Image: "platform"},
			}}), 0o600); err != nil {
				t.Fatal(err)
			}
			id := strings.Repeat("a", 64)
			volume := p.composeProject() + "_pgdata"
			c := managedPostgresState{ID: id, Image: idOfImage, Created: "created"}
			c.State.Running, c.State.StartedAt = test.initialRunning, "started"
			if test.initialRunning {
				c.State.Status = "running"
			} else {
				c.State.Status, c.State.FinishedAt = "exited", "finished"
			}
			c.Config.Image, c.Config.StopSignal = image, "SIGINT"
			if test.wrongSignal {
				c.Config.StopSignal = "SIGTERM"
			}
			c.Config.Labels = map[string]string{"com.docker.compose.project": p.composeProject(),
				"com.docker.compose.service": "postgres", "ai.drost.sentry.installation": p.Installation,
				"ai.drost.sentry.component": "postgres"}
			c.Config.Cmd = []string{"postgres", "-c", "listen_addresses="}
			c.Mounts = append(c.Mounts, struct {
				Name, Type, Destination string
				RW                      bool
			}{volume, "volume", managedPostgresDataDir, true})
			if test.foreign {
				c.Mounts[0].Name = "unexpected_postgres_data"
			}
			var operations []string
			prevDocker, prevCompose, prevStop := upgradeDocker, composeProjectRun, managedPostgresFastStop
			t.Cleanup(func() { upgradeDocker, composeProjectRun, managedPostgresFastStop = prevDocker, prevCompose, prevStop })
			upgradeDocker = func(args ...string) ([]byte, error) {
				switch args[0] {
				case "ps":
					return []byte(id + "\n"), nil
				case "inspect":
					return json.Marshal([]managedPostgresState{c})
				case "run":
					operations = append(operations, "native-control")
					if !slices.Contains(args, "type=volume,source="+volume+",target="+managedPostgresDataDir+",readonly,volume-nocopy") ||
						!slices.Contains(args, c.Image) || !slices.Contains(args, managedPostgresControl) || !slices.Contains(args, "LC_ALL=C") {
						t.Fatalf("wrong read-only native PG scope: %v", args)
					}
					return []byte("Database cluster state:  " + test.stopState + "\n"), nil
				default:
					t.Fatalf("unexpected Docker call: %v", args)
					return nil, nil
				}
			}
			composeProjectRun = func(project, manifest string, _ io.Writer, args ...string) error {
				if project != p.composeProject() || manifest != file {
					t.Fatalf("wrong installed project/manifest %s %s", project, manifest)
				}
				operations = append(operations, strings.Join(args, " "))
				return nil
			}
			managedPostgresFastStop = func(target string) error {
				operations = append(operations, "postgres-sigint")
				if target != id {
					t.Fatalf("stop changed exact role: %s", target)
				}
				if test.transportError {
					return errors.New("simulated Docker stop error")
				}
				c.State.Running, c.State.Status, c.State.FinishedAt = false, "exited", "finished"
				if test.forced {
					c.State.ExitCode = 137
				}
				return nil
			}
			if test.remove {
				err = RemoveCustomer(p, false, io.Discard)
			} else {
				err = StopCustomer(p, false, io.Discard)
			}
			proofFile := filepath.Join(p.Layout().Root, "postgresql-last-shutdown.json")
			if test.wantErr {
				if err == nil || slices.Contains(operations, "down") || ((test.foreign || test.wrongSignal || test.foreignImage) && len(operations) != 0) ||
					(test.remove && !slices.Contains(operations, "postgres-sigint")) {
					t.Fatalf("failure removed or mutated an unverified scope: %v %v", err, operations)
				}
				if test.foreignImage && !strings.Contains(err.Error(), "not a pinned dependency image") {
					t.Fatalf("foreign image was refused for the wrong reason: %v", err)
				}
				if _, err := os.Stat(proofFile); !os.IsNotExist(err) {
					t.Fatalf("recorded clean proof after failure: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			order := []string{"native-control", "down"}
			if test.initialRunning {
				order = append([]string{"stop gateway platform", "postgres-sigint"}, order...)
			}
			if !slices.Equal(operations, order) {
				t.Fatalf("unexpected physical order: %v", operations)
			}
			if proof, err := os.ReadFile(proofFile); err != nil || !strings.Contains(string(proof), id) {
				t.Fatalf("clean-state proof was not retained: %v", err)
			}
		})
	}
}
