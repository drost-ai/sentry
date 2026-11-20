package localctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// AppliedRelease records the release an installation runs, for upgrade
// and rollback checks.
type AppliedRelease struct {
	Version        string   `json:"version"`
	ManifestSHA256 string   `json:"manifest_sha256"`
	BboltSchema    int      `json:"bbolt_catalog_schema"`
	PostgresSchema int      `json:"postgresql_catalog_schema"`
	UpgradeFrom    []string `json:"upgrade_from"`
	RuntimeImage   string   `json:"runtime_image_config"`
	// EdgeImage is the front door and restoration path image (absent in
	// records of earlier releases).
	EdgeImage string `json:"edge_image_config,omitempty"`
}

// ReleaseChange is the plan's view of a release change.
type ReleaseChange struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Kind     string `json:"kind"` // upgrade | rollback | same
	Canary   string `json:"canary"`
	Schema   string `json:"schema"`
	Downtime string `json:"downtime"`
	DataNote string `json:"data"`
	// FrontDoorRecreated: the edge image changes (or the running one is
	// not recorded), so the front door and the restoration path restart;
	// the change is planned maintenance with ClientOutageBudgetSeconds.
	FrontDoorRecreated        bool `json:"front_door_recreated"`
	PlannedMaintenance        bool `json:"planned_maintenance"`
	ClientOutageBudgetSeconds int  `json:"client_outage_budget_seconds,omitempty"`
}

// UpgradeOutageBudget is the longest a release change that recreates the
// front door may leave the client listener without an answer on the
// reference Linux host; qualification fails a longer one.
const UpgradeOutageBudget = 30 * time.Second

// releaseChange compares the applied release with the profile's.
func (p *Profile) releaseChange(cp *Checkpoints) (*ReleaseChange, error) {
	u, err := loadCatalogUpgrade(p)
	if err != nil {
		return nil, err
	}
	if u != nil {
		r, err := p.release()
		if err != nil {
			return nil, err
		}
		floor := u.SchemaFloor
		if u.MigrationStarted {
			floor = max(floor, u.CandidateSchema)
		}
		if r.Verified.Manifest.Compatibility.PostgresSchema < floor {
			return nil, errors.New("release is below the irreversible catalog upgrade floor; resume the pinned candidate")
		}
	}
	if cp == nil || cp.Release == nil {
		return nil, nil
	}
	r, err := p.release()
	if err != nil {
		return nil, err
	}
	m := r.Verified.Manifest
	from := cp.Release
	if from.ManifestSHA256 == r.Verified.Digest {
		return nil, nil
	}
	ch := &ReleaseChange{From: from.Version, To: m.Version}
	contains := func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	}
	schema := func() string {
		return fmt.Sprintf("bbolt %d -> %d, PostgreSQL %d -> %d", from.BboltSchema, m.Compatibility.BboltSchema, from.PostgresSchema, m.Compatibility.PostgresSchema)
	}
	switch {
	case contains(m.Compatibility.UpgradeFrom, from.Version):
		ch.Kind = "upgrade"
	case contains(from.UpgradeFrom, m.Version):
		ch.Kind = "rollback"
	case from.Version == m.Version:
		ch.Kind = "rebuild"
	default:
		return nil, fmt.Errorf("release %s does not declare an upgrade path from %s (upgrade_from %v), and %s is not a release %s upgraded from; install an intermediate release or restore into a new installation",
			m.Version, from.Version, m.Compatibility.UpgradeFrom, m.Version, from.Version)
	}
	if m.Compatibility.BboltSchema < from.BboltSchema || m.Compatibility.PostgresSchema < from.PostgresSchema {
		return nil, fmt.Errorf("refused: %s reads catalog schema %s, older than the data's (%s); a binary rollback cannot downgrade the catalog. Restore a backup taken under %s into new state instead (drostctl install restore)",
			m.Version, schema(), schema(), m.Version)
	}
	ch.Schema = schema() + map[bool]string{true: " (unchanged)", false: " (the new platform migrates forward at start; rollback below it is refused)"}[m.Compatibility.BboltSchema == from.BboltSchema && m.Compatibility.PostgresSchema == from.PostgresSchema]
	ch.Canary = "a canary gateway of " + m.Version + " runs in its own project against the running platform and must forward and commit evidence before the running installation is changed"
	ch.FrontDoorRecreated = from.EdgeImage == "" || from.EdgeImage != r.Edge.Image.ConfigDigest
	if ch.FrontDoorRecreated {
		ch.PlannedMaintenance, ch.ClientOutageBudgetSeconds = true, int(UpgradeOutageBudget/time.Second)
		ch.Downtime = fmt.Sprintf("planned maintenance: the edge image changes, so the front door and the restoration path are recreated. While they restart the client listener answers no new connection (at most %d s on the qualified Linux host), every established client connection is closed, and an emergency restoration cannot be opened. The gateway and platform containers are recreated as well. Run it in a maintenance window", ch.ClientOutageBudgetSeconds)
	} else {
		ch.Downtime = "the gateway and platform containers are recreated; the front door, its state and the restoration path keep running. New connections wait at the front door while the gateway restarts (up to 15 s); established connections through the old gateway are closed"
	}
	ch.DataNote = "evidence, keys, credentials, grants and active controls stay; the profile and its overrides are unchanged; restoring data is a separate operation (drostctl install restore)"
	return ch, nil
}

func (p *Profile) appliedRelease() (*AppliedRelease, error) {
	r, err := p.release()
	if err != nil {
		return nil, err
	}
	m := r.Verified.Manifest
	return &AppliedRelease{Version: m.Version, ManifestSHA256: r.Verified.Digest, BboltSchema: m.Compatibility.BboltSchema, PostgresSchema: m.Compatibility.PostgresSchema,
		UpgradeFrom: m.Compatibility.UpgradeFrom, RuntimeImage: r.Runtime.Image.ConfigDigest, EdgeImage: r.Edge.Image.ConfigDigest}, nil
}

// Canary layout.
func (l Layout) canaryRoot() string    { return filepath.Join(l.Root, "canary") }
func (l Layout) canarySecrets() string { return filepath.Join(l.canaryRoot(), "secrets") }
func (l Layout) canaryState() string   { return filepath.Join(l.canaryRoot(), "state") }

func (p *Profile) canaryProject() string { return "drost-sentry-" + p.Installation + "-canary" }

const canaryPort = "18444"

func (p *Profile) gatewayCanaryConfig(producer string) map[string]any {
	cfg := p.GatewayConfig()
	cfg["producer"], cfg["state_dir"] = producer, "/canary/state"
	cfg["spool_key_file"], cfg["producer_token_file"], cfg["probe_key_file"] = "/canary/secrets/spool.key", "/canary/secrets/producer.token", "/canary/secrets/probe.key"
	delete(cfg, "executor_token_file")
	// This sandbox uses a direct TLS listener. Exercise ordinary capture
	// here; the production PROXY-v2 configuration retains its commitment.
	delete(cfg, "tls_channel_binding")
	listener := cfg["listeners"].([]any)[0].(map[string]any)
	canaryListener := map[string]any{"id": "canary", "kind": contract.ListenerDirect, "listen": "0.0.0.0:" + canaryPort, "tls": listener["tls"]}
	cfg["listeners"] = []any{canaryListener}
	cfg["trust"] = map[string]any{"rule_id": p.Installation + "-canary", "revision": 1}
	return cfg
}

// runCanary starts the new release's gateway as a canary: its own
// project, its own producer principal and spool, no executor credential
// (it enforces nothing), a direct TLS listener published on host loopback
// only. It must stay up, forward requests to the application and have the
// running platform commit their evidence. The canary is removed afterwards
// whatever the result; the running installation is not touched.
func (p *Profile) runCanary(out io.Writer) (string, error) {
	r, err := p.release()
	if err != nil {
		return "", err
	}
	l := p.Layout()
	for _, d := range []string{l.canaryRoot(), l.canarySecrets(), l.canaryState()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return "", err
		}
	}
	admin, err := p.adminClient()
	if err != nil {
		return "", err
	}
	if err := waitHealthy(admin, 20*time.Second); err != nil {
		return "", fmt.Errorf("the running platform is needed for the canary: %w", err)
	}
	ctx := context.Background()
	producer := p.Gateway.Producer + "-canary"
	if _, err := p.ensurePrincipal(ctx, admin, contract.CreatePrincipalRequest{Name: producer + "-producer", Role: contract.RoleProducer, Target: p.Target.ID, Producer: producer},
		filepath.Join(l.canarySecrets(), "producer.token"), out); err != nil {
		return "", err
	}
	for _, k := range []struct{ name, purpose string }{{"spool.key", "gateway-spool"}} {
		path := filepath.Join(l.canarySecrets(), k.name)
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			if _, err := seal.GenerateKeyFile(path, k.purpose); err != nil {
				return "", err
			}
		}
	}
	probe, err := os.ReadFile(filepath.Join(l.SecretsGateway, "probe.key"))
	if err != nil {
		return "", err
	}
	if err := writeFile(filepath.Join(l.canarySecrets(), "probe.key"), probe, 0o600, true); err != nil {
		return "", err
	}
	cfg := p.gatewayCanaryConfig(producer)
	if err := writeFile(filepath.Join(l.canaryRoot(), "gateway.json"), renderJSON(cfg), 0o600, true); err != nil {
		return "", err
	}
	svc := hardened(p, r.Runtime.Image.Reference, "gateway-canary")
	svc.Restart = ""
	svc.Command = []string{"/sentry/sentry-gateway", "serve", "-config", "/canary/gateway.json"}
	svc.Volumes = []string{
		mountSpec(filepath.Join(l.canaryRoot(), "gateway.json"), "/canary/gateway.json", "ro"),
		mountSpec(l.canarySecrets(), "/canary/secrets", "ro"),
		mountSpec(l.canaryState(), "/canary/state", ""),
		mountSpec(l.tlsLive(), "/state/edge-tls", "ro"),
	}
	svc.Ports = []string{"127.0.0.1::" + canaryPort}
	svc.Networks = map[string]map[string]any{"runtime": {}, "app": {}}
	manifest := renderJSON(composeManifest{Name: p.canaryProject(), Services: map[string]composeService{"gateway": svc},
		Networks: map[string]any{"runtime": composeNetworkDef{Name: p.runtimeNetworkName(), External: true}, "app": composeNetworkDef{Name: p.Customer.Application.Network, External: true}}})
	file := filepath.Join(l.canaryRoot(), "compose.json")
	if err := writeFile(file, manifest, 0o600, true); err != nil {
		return "", err
	}
	defer composeProjectRun(p.canaryProject(), file, io.Discard, "down")
	if err := composeProjectRun(p.canaryProject(), file, out, "up", "-d"); err != nil {
		return "", err
	}
	portOut, err := exec.Command("docker", "compose", "--project-name", p.canaryProject(), "-f", file, "--env-file", os.DevNull, "port", "gateway", canaryPort).Output()
	if err != nil {
		return "", fmt.Errorf("canary gateway did not publish its port: %w", err)
	}
	addr := strings.TrimSpace(string(portOut))
	// The canary is reached like the client path: the issuing CA, the
	// application's name and, when the application requires one, the
	// installation's client certificate.
	client, err := p.customerClient(addr, 5*time.Second)
	if err != nil {
		return "", err
	}
	since := time.Now().UTC().Add(-time.Second)
	var served int
	var last error
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline) && served < 3; time.Sleep(300 * time.Millisecond) {
		resp, err := client.Get(p.appURL(p.adapterHealth()))
		if err != nil {
			last = err
			continue
		}
		resp.Body.Close()
		if resp.StatusCode >= 500 {
			last = fmt.Errorf("answered %s", resp.Status)
			continue
		}
		served++
	}
	if served < 3 {
		return "", fmt.Errorf("bad binary canary: %s did not serve the application (%v); the running installation was not changed", r.Verified.Manifest.Version, last)
	}
	reader, err := p.readerClient()
	if err != nil {
		return "", err
	}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		var page contract.ObservationPage
		if reader.Do(ctx, "POST", "/v1/observations/query", contract.ObservationQuery{Target: p.Target.ID, Since: &since, Limit: 200}, &page) != nil {
			continue
		}
		for _, ob := range page.Observations {
			if ob.Source != nil && ob.Source.TrustRule == p.Installation+"-canary" && ob.Durability.State == contract.DurabilityLocalDurable {
				return fmt.Sprintf("canary %s served %d requests through %s and its evidence %s was committed; canary removed", r.Verified.Manifest.Version, served, addr, ob.EvidenceID), nil
			}
		}
	}
	return "", fmt.Errorf("bad binary canary: the platform committed no evidence from the %s canary gateway; the running installation was not changed", r.Verified.Manifest.Version)
}

// RemoveCustomer removes this installation's runtime and edge projects and
// their owned networks. With restoreApp, a completed cutover is reverted
// first, so clients reach the application as before installation;
// otherwise a cut-over installation is refused (clients would lose the
// front door). Evidence, keys, credentials, configuration, the state
// directory and data volumes stay; purge is separate.
func RemoveCustomer(p *Profile, restoreApp bool, out io.Writer) error {
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return err
	}
	defer unlock()
	return removeCustomerProfile(p, restoreApp, out)
}
func removeCustomerProfile(p *Profile, restoreApp bool, out io.Writer) error {
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return err
	}
	// An interrupted cutover (or an incomplete revert) may already have
	// changed the application's files: it is reverted like a completed one.
	j, err := loadAppJournal(p.Layout())
	if err != nil {
		return err
	}
	if cp.revertPending() || j != nil {
		if !restoreApp {
			return errors.New("clients reach the application through this installation's front door (or a cutover was interrupted): remove with -restore-application (reverts the application change first) or revert the cutover yourself")
		}
		if err := revertCutoverProfile(p, out); err != nil {
			return err
		}
		// The revert recorded its own steps and cleared the cutover:
		// continue from that record, not the one loaded before it.
		if cp, err = LoadCheckpoints(p); err != nil {
			return err
		}
	}
	l := p.Layout()
	if err := composeProjectRun(p.composeProject(), composeFile(p), out, "down"); err != nil {
		return err
	}
	if err := composeProjectRun(p.edgeComposeProject(), edgeComposeFile(l, false), out, "down"); err != nil {
		return err
	}
	// The networks are external to the projects (prepare creates them).
	nets, err := p.removeNetworks(out)
	if err != nil {
		return err
	}
	cp.Phase = PhaseRemoved
	cp.Steps = append(cp.Steps, Step{Operation: "remove", Name: "projects", State: "done", At: time.Now().UTC(), Detail: "runtime and edge containers removed; networks: " + nets + "; state, evidence, keys and volumes kept"})
	if err := cp.save(p); err != nil {
		return err
	}
	fmt.Fprintf(out, "removed the runtime and edge projects; kept %s and data volumes (purge is separate)\n", l.Root)
	return nil
}

// PurgeScope lists exactly what purge deletes.
func (p *Profile) PurgeScope() []string {
	l := p.Layout()
	scope := []string{"directory " + l.Root + " (keys, credentials, configuration, evidence, catalog, spool, front door state and audit)", "file " + l.checkpointsFile()}
	if p.composePostgres() {
		scope = append(scope, "volumes "+p.composeProject()+"_"+composePGData+" and "+p.composeProject()+"_"+composePGSocket+" (the PostgreSQL catalog)")
	}
	return scope
}

// PurgeCustomer deletes the installation's data after removal. confirm must
// equal the installation name; it is never part of stop, rollback or
// removal.
func PurgeCustomer(p *Profile, confirm string, out io.Writer) error {
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return err
	}
	defer unlock()
	return purgeCustomerProfile(p, confirm, out)
}
func purgeCustomerProfile(p *Profile, confirm string, out io.Writer) error {
	if confirm != p.Installation {
		return fmt.Errorf("purge deletes %s; pass -confirm %s to proceed", strings.Join(p.PurgeScope(), "; "), p.Installation)
	}
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return err
	}
	if cp.Phase != PhaseRemoved {
		return errors.New("purge needs a removed installation: run drostctl install remove first")
	}
	if p.composePostgres() {
		for _, v := range []string{composePGData, composePGSocket} {
			name := p.composeProject() + "_" + v
			if o, err := exec.Command("docker", "volume", "rm", name).CombinedOutput(); err != nil && !strings.Contains(string(o), "no such volume") {
				return fmt.Errorf("volume %s: %s", name, strings.TrimSpace(string(o)))
			}
			fmt.Fprintf(out, "  removed volume %s\n", name)
		}
	}
	l := p.Layout()
	if err := os.RemoveAll(l.Root); err != nil {
		return err
	}
	fmt.Fprintf(out, "  removed %s\n", l.Root)
	if err := os.Remove(l.checkpointsFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Fprintf(out, "purged installation %s\n", p.Installation)
	return nil
}
