package localctl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/discovery"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/release"
)

// CheckpointsFormat identifies the installation's checkpoint log.
const CheckpointsFormat = "drost.sentry.install-checkpoints.v1"

// Installation phases.
const (
	PhasePlanned     = "planned"
	PhasePreparing   = "preparing"
	PhasePrepared    = "prepared"
	PhaseCuttingOver = "cutting_over"
	PhaseCutover     = "cutover"
	// PhaseReverting: a revert of the cutover started and is not complete
	// (the application's files or exposure are not yet back); it is
	// repeated with revert-cutover or remove -restore-application.
	PhaseReverting = "reverting"
	PhaseReverted  = "reverted"
	PhaseStopped   = "stopped"
	PhaseRemoved   = "removed"
)

// Checkpoints is the durable progress log of a customer installation. Each
// step is recorded as started before it runs and done or failed after, so
// an interrupted command knows which step's outcome is unknown and checks
// the actual state before repeating it.
type Checkpoints struct {
	Activation           string `json:"activation,omitempty"`
	ObservationStart     int64  `json:"observation_start_unix,omitempty"`
	ObservationStore     string `json:"observation_store,omitempty"`
	NextObservationStart int64  `json:"next_observation_start_unix,omitempty"`
	Format               string `json:"format"`
	Installation         string `json:"installation"`
	// ReviewedDigest is the plan the operator approved; PlanDigest the same
	// plan once apply bound the files it generated (TLS material, keys).
	ReviewedDigest string `json:"reviewed_plan_digest"`
	PlanDigest     string `json:"plan_digest"`
	Phase          string `json:"phase"`
	CutoverDone    bool   `json:"cutover_done"`
	// Release is the release the installation last prepared successfully.
	Release *AppliedRelease `json:"release,omitempty"`
	// ProbeCA is the digest of the CA file the running platform trusts for
	// its verification probes (it reads it at start).
	ProbeCA string `json:"probe_ca_sha256,omitempty"`
	// PlatformInputs is the digest of everything else the running
	// platform read at start: its configuration and the front door
	// receipt key it reconciles against.
	PlatformInputs string `json:"platform_inputs_sha256,omitempty"`
	// ServiceInputs are the digests of the files the gateway, the front
	// door and the restoration path read at start, as they were when each
	// was last (re)started by prepare.
	ServiceInputs map[string]string `json:"service_inputs_sha256,omitempty"`
	Steps         []Step            `json:"steps"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// Step is one recorded step.
type Step struct {
	Operation string    `json:"operation"`
	Name      string    `json:"name"`
	State     string    `json:"state"` // started | done | failed | reconciled
	At        time.Time `json:"at"`
	Detail    string    `json:"detail,omitempty"`
}

// LoadCheckpoints reads the checkpoint log (a fresh one when none exists).
func LoadCheckpoints(p *Profile) (*Checkpoints, error) {
	data, err := os.ReadFile(p.Layout().checkpointsFile())
	if errors.Is(err, os.ErrNotExist) {
		return &Checkpoints{Format: CheckpointsFormat, Installation: p.Installation, Phase: PhasePlanned, Steps: []Step{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var c Checkpoints
	if err := json.Unmarshal(data, &c); err != nil || c.Format != CheckpointsFormat {
		return nil, fmt.Errorf("checkpoint log %s is unreadable; inspect it before continuing", p.Layout().checkpointsFile())
	}
	return &c, nil
}

func (c *Checkpoints) save(p *Profile) error {
	c.UpdatedAt = time.Now().UTC()
	return writeFile(p.Layout().checkpointsFile(), renderJSON(c), 0o600, true)
}

// unknownOutcome is the step that was started and never finished.
func (c *Checkpoints) unknownOutcome() *Step {
	open := map[string]*Step{}
	for i := range c.Steps {
		s := &c.Steps[i]
		key := s.Operation + "/" + s.Name
		if s.State == "started" {
			open[key] = s
		} else {
			delete(open, key)
		}
	}
	for _, s := range open {
		return s
	}
	return nil
}

// step runs fn as a recorded step.
func (c *Checkpoints) step(p *Profile, out io.Writer, op, name string, fn func() (string, error)) error {
	c.Steps = append(c.Steps, Step{Operation: op, Name: name, State: "started", At: time.Now().UTC()})
	if err := c.save(p); err != nil {
		return err
	}
	start := time.Now()
	detail, err := fn()
	state := "done"
	if err != nil {
		state, detail = "failed", err.Error()
	}
	c.Steps = append(c.Steps, Step{Operation: op, Name: name, State: state, At: time.Now().UTC(), Detail: detail})
	if serr := c.save(p); serr != nil && err == nil {
		err = serr
	}
	fmt.Fprintf(out, "  %-8s %-22s %s (%s)\n", op, name, state, time.Since(start).Round(time.Millisecond))
	return err
}

// composeProject runs docker compose for one of the installation's own
// projects with its generated manifest; nothing in the environment or the
// working directory can change what runs.
// composeProjectRun runs docker compose for one project (tests replace it).
var composeProjectRun = func(project, manifest string, out io.Writer, args ...string) error {
	if err := externalizeNetworks(manifest); err != nil {
		return err
	}
	full := append([]string{"compose", "--project-name", project, "-f", manifest, "--env-file", os.DevNull}, args...)
	cmd := exec.Command("docker", full...)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Env = append(composeEnviron(os.Environ()), "COMPOSE_PROJECT_NAME="+project)
	return cmd.Run()
}

// requireCustomerPlan checks a reviewed plan against a fresh one. A plan
// already applied matches when the reviewed digest is the one approved and
// the fresh plan is the one apply recorded (apply binds the files it
// generated, which changes the digest once).
func requireCustomerPlan(p *Profile, reviewed *Plan, cp *Checkpoints) (*Plan, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	plan, err := BuildPlan(p)
	if err != nil {
		return nil, err
	}
	if reviewed == nil {
		return nil, errors.New("a reviewed plan is required (drostctl install plan -out plan.json, then pass -plan plan.json)")
	}
	if reviewed.Digest == plan.Digest || (cp.ReviewedDigest == reviewed.Digest && cp.PlanDigest == plan.Digest) {
		return plan, nil
	}
	return nil, ErrPlanDrift
}

// Prepare installs and starts Sentry without moving application traffic:
// it verifies and loads the release, creates local state, starts the edge
// project (front door on its loopback staging and control ports only, the
// restoration path idle) and the runtime project, reconciles principals,
// target configuration and grants, and checks the full path through the
// staging port. Running it again resumes: every step checks the actual
// state, so an interrupted step is completed, not duplicated.
func Prepare(p *Profile, reviewed *Plan, out io.Writer) error {
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return err
	}
	defer unlock()
	if err := p.refuseUnresolvedCaptureCheckpoint(); err != nil {
		return err
	}
	return prepareCustomer(p, reviewed, out)
}
func prepareCustomer(p *Profile, reviewed *Plan, out io.Writer) error {
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return err
	}
	if cp.Phase == PhaseReverting {
		return errors.New("a revert of the cutover is incomplete; repeat it first (drostctl install revert-cutover)")
	}
	plan, err := requireCustomerPlan(p, reviewed, cp)
	if err != nil {
		return err
	}
	if err := p.hostPreflight(cp, out); err != nil {
		return err
	}
	if p.observing() {
		if err := p.preflightObservationPlacement(); err != nil {
			return err
		}
	}
	if s := cp.unknownOutcome(); s != nil {
		fmt.Fprintf(out, "  resuming: step %s/%s started at %s without a recorded outcome; its state is checked before it runs again\n", s.Operation, s.Name, s.At.Format(time.RFC3339))
		cp.Steps = append(cp.Steps, Step{Operation: s.Operation, Name: s.Name, State: "reconciled", At: time.Now().UTC(), Detail: "outcome unknown after an interruption; re-checked by running the idempotent step"})
	}
	if reviewed.Digest == plan.Digest {
		cp.ReviewedDigest = reviewed.Digest
	}
	cp.PlanDigest, cp.Phase = plan.Digest, PhasePreparing
	if cp.Activation == ActivationObserving && cp.ObservationStart != p.observationStart {
		cp.NextObservationStart = p.observationStart
	} else {
		cp.Activation, cp.ObservationStart, cp.ObservationStore = p.activation, p.observationStart, p.observationStore
	}
	if err := cp.save(p); err != nil {
		return err
	}
	r, err := p.release()
	if err != nil {
		return err
	}
	change, err := p.releaseChange(cp)
	if err != nil {
		return err
	}
	l := p.Layout()
	steps := []struct {
		name string
		fn   func() (string, error)
	}{
		{"verify-release", func() (string, error) {
			policy, err := p.trustPolicy()
			if err != nil {
				return "", err
			}
			_, rep, err := release.VerifyDir(p.Resolve(p.Customer.Release.Dir), r.Arch, policy)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%s %s (%s), %d files", rep.Version, rep.Class, rep.ClassNote, len(rep.Verified)), nil
		}},
		{"load-images", func() (string, error) {
			policy, err := p.trustPolicy()
			if err != nil {
				return "", err
			}
			_, loaded, err := release.LoadImages(context.Background(), p.Resolve(p.Customer.Release.Dir), r.Arch, policy)
			if err != nil {
				return "", err
			}
			var ids []string
			for _, img := range loaded {
				ids = append(ids, img.Reference+"="+img.ImageID[:19])
			}
			return strings.Join(ids, ", "), nil
		}},
		{"canary", func() (string, error) {
			if p.observing() {
				return "observing runtime verified through its own staging path", nil
			}
			if change == nil {
				return "no release change", nil
			}
			return p.runCanary(out)
		}},
		{"dependencies", func() (string, error) { return p.ensureDependencies(out) }},
		{"apply", func() (string, error) {
			applied, err := applyProfile(p, plan, io.Discard)
			if err != nil {
				return "", err
			}
			cp.PlanDigest = applied.Digest
			return "plan " + applied.Digest[:16], nil
		}},
		{"edge-network", func() (string, error) {
			if err := p.customerSubnetPreflight(); err != nil {
				return "", err
			}
			return p.ensureNetworks()
		}},
		{"edge-up", func() (string, error) {
			began := time.Now()
			file := edgeComposeFile(l, cp.CutoverDone)
			if err := composeProjectRun(p.edgeComposeProject(), file, out, "up", "-d", "--remove-orphans"); err != nil {
				return "", err
			}
			var done []string
			for _, svc := range []string{"frontdoor", "restoration"} {
				d, err := p.restartIfChanged(cp, p.edgeComposeProject(), file, svc, began, out)
				if err != nil {
					return "", err
				}
				if d != "" {
					done = append(done, d)
				}
			}
			return strings.Join(done, "; "), nil
		}},
		{"runtime-up", func() (string, error) {
			began := time.Now()
			if p.observing() {
				return p.startObservingRuntime(cp, began, out)
			}
			pinned, err := composePostgresPrepare(p, out)
			if err != nil {
				return "", err
			}
			if err := p.allowComposePlatformStart(pinned); err != nil {
				return "", err
			}
			if err := composeProjectRun(p.composeProject(), pinned, out, "up", "-d", "--no-deps", "platform"); err != nil {
				return "", err
			}
			// The platform reads its probe CA, its configuration and the
			// front door receipt key at start: a change (a certificate from
			// another issuer, a new configuration field) needs a platform
			// restart, or verification probes would distrust the new
			// certificate and reconciliation would use the old key.
			detail := ""
			ca, _ := fileDigest(p.Layout().customerProbeCA())
			inputs := p.platformInputsDigest()
			var why []string
			if ca != "" && cp.ProbeCA != "" && cp.ProbeCA != ca {
				why = append(why, "trust the new issuing CA")
			}
			if cp.PlatformInputs != "" && cp.PlatformInputs != inputs {
				why = append(why, "read its changed configuration")
			}
			if started, ok := serviceStartedAt(p.Installation, "platform"); ok && started.After(began) {
				why = nil // (re)created by this step: it read the current inputs
			}
			if len(why) > 0 {
				if err := composeProjectRun(p.composeProject(), composeFile(p), out, "restart", "platform"); err != nil {
					return "", err
				}
				detail = "platform restarted to " + strings.Join(why, " and ")
			}
			if ca != "" {
				cp.ProbeCA = ca
			}
			cp.PlatformInputs = inputs
			if err := reconcileProfile(p, out); err != nil {
				return "", err
			}
			if err := p.finishComposeUpgrade(); err != nil {
				return "", err
			}
			if err := composeProjectRun(p.composeProject(), composeFile(p), out, "up", "-d", "--no-deps", "--remove-orphans", "gateway"); err != nil {
				return "", err
			}
			d, err := p.restartIfChanged(cp, p.composeProject(), composeFile(p), "gateway", began, out)
			if err != nil {
				return "", err
			}
			if d != "" {
				detail = strings.TrimPrefix(detail+"; "+d, "; ")
			}
			return detail, nil
		}},
		{"tls-current", func() (string, error) { return p.ensureCurrentCertificate(out) }},
		{"ready", func() (string, error) {
			if p.observing() {
				if err := p.verifyObservationProcesses(context.Background()); err != nil {
					return "", err
				}
			}
			return p.customerReady(p.Customer.FrontDoor.StagingListen, 60*time.Second)
		}},
	}
	for _, s := range steps {
		if err := cp.step(p, out, "prepare", s.name, s.fn); err != nil {
			cp.Phase = PhasePlanned
			if cp.CutoverDone {
				cp.Phase = PhaseCutover
			}
			cp.save(p)
			return fmt.Errorf("prepare step %s: %w (run the same command again to resume)", s.name, err)
		}
	}
	cp.Phase = PhasePrepared
	if cp.CutoverDone {
		cp.Phase = PhaseCutover
	}
	if cp.Release, err = p.appliedRelease(); err != nil {
		return err
	}
	cp.ObservationStart, cp.ObservationStore, cp.NextObservationStart = p.observationStart, p.observationStore, 0
	return cp.save(p)
}

func (p *Profile) trustPolicy() (*release.TrustPolicy, error) {
	data, err := os.ReadFile(p.Resolve(p.Customer.Release.TrustPolicy))
	if err != nil {
		return nil, err
	}
	return release.DecodeTrustPolicy(data)
}

// servedCertificates returns the SHA-256 of the certificate the gateway
// presents (through the staging listener) and the one the restoration path
// presents (through the front door's destination probe).
func (p *Profile) servedCertificates() (gateway, restoration string, err error) {
	host, port, _ := net.SplitHostPort(p.Customer.FrontDoor.StagingListen)
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", net.JoinHostPort(host, port),
		&tls.Config{ServerName: p.Customer.Application.Hostname, InsecureSkipVerify: true}) //nolint:gosec // identity only
	if err == nil {
		if certs := conn.ConnectionState().PeerCertificates; len(certs) > 0 {
			gateway = sha256Hex(certs[0].Raw)
		}
		conn.Close()
	}
	ctl, cerr := emergency.NewClient("http://" + p.Customer.FrontDoor.ControlListen)
	if cerr != nil {
		return gateway, "", cerr
	}
	st, serr := ctl.Status(context.Background(), true)
	if serr == nil {
		restoration = st.Destination.CertSHA256
	}
	return gateway, restoration, errors.Join(err, serr)
}

// ensureCurrentCertificate confirms that the gateway and the restoration
// path present the certificate apply installed. Both reload replaced files
// by themselves within a second; when the engine's file sharing does not
// propagate a replacement (seen with Docker Desktop's VM), the component
// that still presents the old certificate is restarted and that is
// recorded. The restoration path carries no traffic unless activated; a
// gateway restart interrupts its connections for a few seconds.
func (p *Profile) ensureCurrentCertificate(out io.Writer) (string, error) {
	want, err := emergency.CertFileSHA256(filepath.Join(p.Layout().tlsLive(), "server.crt"))
	if err != nil {
		return "", err
	}
	deadline := time.Now().Add(5 * time.Second)
	var gw, rs string
	for {
		gw, rs, _ = p.servedCertificates()
		if (gw == want && rs == want) || time.Now().After(deadline) {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if gw == want && rs == want {
		return "gateway and restoration path present " + want[:16], nil
	}
	var restarted []string
	if rs != want {
		if err := composeProjectRun(p.edgeComposeProject(), edgeComposeFile(p.Layout(), p.cutoverDone()), out, "restart", "restoration"); err != nil {
			return "", err
		}
		restarted = append(restarted, "restoration")
	}
	if gw != want {
		if err := composeProjectRun(p.composeProject(), composeFile(p), out, "restart", "gateway"); err != nil {
			return "", err
		}
		restarted = append(restarted, "gateway")
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if gw, rs, _ = p.servedCertificates(); gw == want && rs == want {
			return fmt.Sprintf("restarted %s: the engine did not propagate the replaced certificate files to the running container; now presenting %s", strings.Join(restarted, " and "), want[:16]), nil
		}
	}
	return "", fmt.Errorf("after restarting %s the gateway presents %.16s and the restoration path %.16s, not the installed certificate %.16s", strings.Join(restarted, " and "), gw, rs, want)
}

func (p *Profile) cutoverDone() bool {
	cp, err := LoadCheckpoints(p)
	return err == nil && cp.CutoverDone
}

// hostEligibilityFunc places the engine's host against the preview
// contract (tests replace it).
var hostEligibilityFunc = discovery.HostEligibility

// hostPreflight checks the host against the preview contract (platform,
// versions, capacity) before prepare changes anything. A host that is not
// eligible is refused for a first installation, with discovery's reasons;
// an existing installation is only warned (a host whose free disk shrank
// must still be able to rotate a certificate or roll back). A host that
// cannot be inspected is left to the steps, which report the engine.
func (p *Profile) hostPreflight(cp *Checkpoints, out io.Writer) error {
	e, err := hostEligibilityFunc(context.Background())
	if err != nil || e.Status != discovery.StatusIneligible {
		return nil
	}
	reasons := strings.Join(e.Reasons, "; ")
	if cp.Release == nil {
		return fmt.Errorf("this host is not eligible for the customer preview: %s. Nothing was changed: no image was loaded or pulled and the application was not touched. drostctl discover lists each problem with its repair", reasons)
	}
	fmt.Fprintf(out, "  warning: this host is no longer eligible for the customer preview: %s (drostctl discover lists the repairs)\n", reasons)
	return nil
}

// externalizeNetworks rewrites, in a manifest an earlier release wrote,
// the installation's runtime and edge network entries to external ones,
// leaving everything else as reviewed. Revert, stop and remove run Compose
// with the manifests on disk; with this they never make Compose recreate a
// network either. Manifests this release renders are unchanged.
func externalizeNetworks(manifest string) error {
	data, err := os.ReadFile(manifest)
	if err != nil {
		return nil // Compose reports a missing manifest itself
	}
	var m map[string]any
	if json.Unmarshal(data, &m) != nil {
		return nil
	}
	nets, _ := m["networks"].(map[string]any)
	changed := false
	for key, v := range nets {
		def, _ := v.(map[string]any)
		name, _ := def["name"].(string)
		if ext, _ := def["external"].(bool); ext || !strings.HasPrefix(name, "drost-sentry-") || !(strings.HasSuffix(name, "-edge") || strings.HasSuffix(name, "-runtime")) {
			continue
		}
		nets[key] = map[string]any{"name": name, "external": true}
		changed = true
	}
	if !changed {
		return nil
	}
	return writeFile(manifest, renderJSON(m), 0o600, true)
}

// customerSubnetPreflight refuses an edge subnet that overlaps a route of
// the host (Docker accepts an explicit subnet that does, and the host's
// traffic to that network can then go to the edge bridge) or a Docker
// network other than this installation's own edge network.
func (p *Profile) customerSubnetPreflight() error {
	want := netip.MustParsePrefix(p.Customer.FrontDoor.Subnet)
	ids, err := loadNetworkIDs(p.Layout())
	if err != nil {
		return err
	}
	out, err := edgeNetworkFunc("network", "ls", "--format", "{{.Name}}")
	if err != nil {
		return fmt.Errorf("listing Docker networks: %w", err)
	}
	// Only the validated edge network can overlap want. Other networks
	// and host routes are checked regardless of their interface names.
	var exemptions []bridgeRoute
	for _, name := range strings.Fields(string(out)) {
		d, err := inspectNetwork(name)
		if err != nil {
			return err
		}
		if d == nil {
			continue
		} // removed since the listing
		if name == p.edgeNetworkName() {
			if err := p.validateNetwork(p.networks()[0], d, ids[name]); err != nil {
				return err
			}
			iface := d.Options["com.docker.network.bridge.name"]
			if iface == "" {
				if len(d.ID) < 12 {
					return fmt.Errorf("network %s has an incomplete Docker ID; cannot identify its bridge", name)
				}
				// Docker's default interface for this inspected
				// user-defined network, not an inference from host names.
				iface = "br-" + d.ID[:12]
			}
			exemptions = append(exemptions, bridgeRoute{iface: iface, subnet: want})
			continue
		}
		for _, c := range d.IPAM.Config {
			other, err := netip.ParsePrefix(c.Subnet)
			if err != nil {
				return fmt.Errorf("Docker network %s has an unreadable subnet %q", name, c.Subnet)
			}
			if other.Overlaps(want) {
				return fmt.Errorf("front_door.subnet %s overlaps Docker network %s (%s); choose another private prefix in the profile; nothing was started", want, name, other)
			}
		}
	}
	if route := hostRouteOverlap(want, exemptions...); route != "" {
		return fmt.Errorf("front_door.subnet %s overlaps the host's route to %s; choose another private prefix in the profile; nothing was started", want, route)
	}
	return nil
}

// bridgeRoute is an exact route of an edge network verified against the
// installation's ownership record and Docker's network metadata.
type bridgeRoute struct {
	iface  string
	subnet netip.Prefix
}

// procNetRoute is the kernel's IPv4 routing table (tests replace it).
var procNetRoute = "/proc/net/route"

// hostRouteOverlap names the first route of the host that overlaps want
// ("" when none does, or when the table cannot be read, as off Linux).
// Default routes are skipped. Any other exemption must match both the
// interface and exact prefix of a verified edge network. Names such as
// docker0 or br-lan do not establish ownership.
func hostRouteOverlap(want netip.Prefix, exemptions ...bridgeRoute) string {
	data, err := os.ReadFile(procNetRoute)
	if err != nil {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		dst, err1 := strconv.ParseUint(f[1], 16, 32)
		mask, err2 := strconv.ParseUint(f[7], 16, 32)
		if err1 != nil || err2 != nil || mask == 0 {
			continue
		}
		// The table holds each address in host byte order (little-endian
		// on the supported platforms).
		addr := netip.AddrFrom4([4]byte{byte(dst), byte(dst >> 8), byte(dst >> 16), byte(dst >> 24)})
		route := netip.PrefixFrom(addr, bits.OnesCount32(uint32(mask))).Masked()
		exempt := false
		for _, known := range exemptions {
			if known.iface == f[0] && known.subnet == route {
				exempt = true
				break
			}
		}
		if exempt {
			continue
		}
		if route.Overlaps(want) {
			return route.String() + " on " + f[0]
		}
	}
	return ""
}

// customerClient returns an HTTPS client that reaches the application's
// name at addr, trusting the issuing CA from the profile.
// clientCertificate is the client certificate drostctl presents on the
// client path when the application asks for one: the qualification client
// certificate of the local test CA, or with operator files the probe
// client certificate the profile names ("" when none applies).
func (p *Profile) clientCertificate() (certFile, keyFile string) {
	t, l := p.Customer.TLS, p.Layout()
	if t.ClientAuth != "request" && t.ClientAuth != "require" {
		return "", ""
	}
	if t.Source == TLSFiles {
		if t.ProbeClientCertFile == "" {
			return "", ""
		}
		return p.Resolve(t.ProbeClientCertFile), p.Resolve(t.ProbeClientKeyFile)
	}
	if _, err := os.Stat(l.edgeClientCert()); err != nil {
		return "", ""
	}
	return l.edgeClientCert(), l.edgeClientKey()
}

func (p *Profile) customerClient(addr string, timeout time.Duration) (*http.Client, error) {
	_, _, ca, _ := p.customerTLSPaths()
	data, err := os.ReadFile(ca)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s holds no certificate", ca)
	}
	tc := &tls.Config{RootCAs: pool, ServerName: p.Customer.Application.Hostname, MinVersion: tls.VersionTLS12}
	if certFile, keyFile := p.clientCertificate(); certFile != "" {
		if cert, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
			tc.Certificates = []tls.Certificate{cert}
		}
	}
	host, port, _ := net.SplitHostPort(addr)
	if host == "0.0.0.0" || host == "" {
		addr = net.JoinHostPort("127.0.0.1", port)
	}
	return &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{Proxy: nil, TLSClientConfig: tc, ForceAttemptHTTP2: p.Customer.TLS.HTTP2,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
			}}}, nil
}

// appURL is the application URL clients use, for path.
func (p *Profile) appURL(path string) string {
	a := p.Customer.Application
	host := a.Hostname
	if a.ClientPort != 443 {
		host += ":" + strconv.Itoa(a.ClientPort)
	}
	return "https://" + host + path
}

// customerReady waits until the front door's control answers, the
// restoration destination presents the reviewed certificate with the
// declared client authentication, and the application answers through the
// front door and the gateway at addr.
func (p *Profile) customerReady(addr string, within time.Duration) (string, error) {
	deadline := time.Now().Add(within)
	cp := p.Customer
	ctl, err := emergency.NewClient("http://" + cp.FrontDoor.ControlListen)
	if err != nil {
		return "", err
	}
	health := "/"
	if p.adapter != nil && p.adapter.HealthPath != "" {
		health = p.adapter.HealthPath
	}
	client, err := p.customerClient(addr, 5*time.Second)
	if err != nil {
		return "", err
	}
	cert, _, _, _ := p.customerTLSPaths()
	want, err := emergency.CertFileSHA256(cert)
	if err != nil {
		return "", err
	}
	var last error
	for time.Now().Before(deadline) {
		st, err := ctl.Status(context.Background(), true)
		switch {
		case err != nil:
			last = fmt.Errorf("front door control: %w", err)
		case st.Destination.ProbeError != "":
			last = fmt.Errorf("restoration path: %s", st.Destination.ProbeError)
		case st.Destination.CertSHA256 != want:
			last = fmt.Errorf("restoration path presents %.16s, not the reviewed certificate %.16s", st.Destination.CertSHA256, want)
		default:
			req, _ := http.NewRequest(http.MethodGet, p.appURL(health), nil)
			resp, err := client.Do(req)
			if err != nil {
				last = fmt.Errorf("application through the front door: %w", err)
				break
			}
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode >= 500 {
				last = fmt.Errorf("application through the front door answered %s", resp.Status)
				break
			}
			return fmt.Sprintf("front door %s, restoration path presents the reviewed certificate (client_auth %s), %s answered %d over %s", st.Mode, st.Destination.ClientAuth, health, resp.StatusCode, resp.Proto), nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return "", last
}

// publishedAppPorts lists the host bindings of the application service's
// HTTP port, from its running containers.
func (p *Profile) publishedAppPorts() ([]string, error) {
	a := p.Customer.Application
	out, err := exec.Command("docker", "ps", "-q", "--filter", "label=com.docker.compose.project="+a.Project, "--filter", "label=com.docker.compose.service="+a.Service).Output()
	if err != nil {
		return nil, err
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil, fmt.Errorf("no running container for %s/%s", a.Project, a.Service)
	}
	data, err := exec.Command("docker", append([]string{"inspect", "--format", "{{json .NetworkSettings.Ports}}"}, ids...)...).Output()
	if err != nil {
		return nil, err
	}
	var bindings []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var ports map[string][]struct{ HostIP, HostPort string }
		if json.Unmarshal([]byte(line), &ports) != nil {
			continue
		}
		for _, b := range ports[strconv.Itoa(a.Port)+"/tcp"] {
			bindings = append(bindings, b.HostIP+":"+b.HostPort)
		}
	}
	return bindings, nil
}

// conflictsWithListen reports whether the application publishes the port
// the front door will take, so the order of the cutover steps changes.
func (p *Profile) conflictsWithListen(bindings []string) bool {
	lhost, lport, _ := net.SplitHostPort(p.Customer.FrontDoor.Listen)
	for _, b := range bindings {
		host, port, _ := net.SplitHostPort(b)
		if port == lport && (host == lhost || host == "0.0.0.0" || lhost == "0.0.0.0" || host == "" || host == "::") {
			return true
		}
	}
	return false
}

// CutoverOptions carry the separately approved application change.
type CutoverOptions struct {
	// AppChange is the approved change plan; nil with Manual means the
	// application's owner removed the published port and cutover only
	// verifies it.
	AppChange *AppChangePlan
	Manual    bool
}

// Cutover moves client traffic to the front door: the approved
// application change removes the application's published HTTP port, and
// the front door's client listener opens. Afterwards the path is verified
// and no published port of the application's HTTP port may remain. On any
// failure the application's files and exposure are restored and the client
// listener closed; evidence and data are kept.
func Cutover(p *Profile, reviewed *Plan, o CutoverOptions, out io.Writer) error {
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return err
	}
	defer unlock()
	if err := p.refuseUnresolvedCaptureCheckpoint(); err != nil {
		return err
	}
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return err
	}
	if cp.Phase == PhaseReverting {
		return errors.New("a revert of the cutover is incomplete; repeat it first (drostctl install revert-cutover)")
	}
	plan, err := requireCustomerPlan(p, reviewed, cp)
	if err != nil {
		return err
	}
	if cp.PlanDigest != plan.Digest || (cp.Phase != PhasePrepared && cp.Phase != PhaseCutover && cp.Phase != PhaseReverted && cp.Phase != PhaseCuttingOver) {
		return fmt.Errorf("cutover needs a prepared installation of this plan (phase %s); run drostctl install prepare first", cp.Phase)
	}
	if o.AppChange == nil && !o.Manual {
		return errors.New("cutover needs the approved application change plan (-app-change change.json) or -app-change manual after the owner made the change")
	}
	l := p.Layout()
	before, err := appBindingsFunc(p)
	if err != nil {
		return err
	}
	cp.Phase = PhaseCuttingOver
	cp.save(p)
	appFirst := p.conflictsWithListen(before)
	edgeUp := func() (string, error) {
		return "client listener " + p.Customer.FrontDoor.Listen, composeProjectRun(p.edgeComposeProject(), edgeComposeFile(l, true), out, "up", "-d", "--remove-orphans")
	}
	appChange := func() (string, error) {
		if o.Manual {
			return "made by the application's owner", nil
		}
		if err := ApplyAppChange(p, o.AppChange, out); err != nil {
			return "", err
		}
		return fmt.Sprintf("removed %s", strings.Join(o.AppChange.Removed, ", ")), nil
	}
	steps := []struct {
		name string
		fn   func() (string, error)
	}{{"front-door-listener", edgeUp}, {"application-change", appChange}}
	if appFirst {
		steps[0], steps[1] = steps[1], steps[0]
	}
	steps = append(steps,
		struct {
			name string
			fn   func() (string, error)
		}{"origin-closed", func() (string, error) {
			deadline := time.Now().Add(30 * time.Second)
			for {
				now, err := appBindingsFunc(p)
				if err == nil && len(now) == 0 {
					return fmt.Sprintf("no published port for container port %d (before: %s)", p.Customer.Application.Port, strings.Join(before, ", ")), nil
				}
				if time.Now().After(deadline) {
					if err != nil {
						return "", err
					}
					return "", fmt.Errorf("the application still publishes %s", strings.Join(now, ", "))
				}
				time.Sleep(500 * time.Millisecond)
			}
		}},
		struct {
			name string
			fn   func() (string, error)
		}{"client-path", func() (string, error) { return p.customerReady(p.Customer.FrontDoor.Listen, 60*time.Second) }},
	)
	for _, s := range steps {
		if err := cp.step(p, out, "cutover", s.name, s.fn); err != nil {
			fmt.Fprintf(out, "  cutover failed at %s; restoring the application's prior exposure\n", s.name)
			rerr := revertCutover(p, cp, out)
			if rerr != nil {
				return fmt.Errorf("cutover step %s: %w; restoring the prior exposure also failed: %v", s.name, err, rerr)
			}
			return fmt.Errorf("cutover step %s: %w; the application's prior files and exposure were restored", s.name, err)
		}
	}
	cp.Phase, cp.CutoverDone = PhaseCutover, true
	return cp.save(p)
}

// revertCutover restores the application change and closes the client
// listener. When the listener holds one of the application's former
// bindings it is closed first, so the application can take its port back;
// if the application then cannot be restored, the listener is reopened so
// clients are served through Sentry rather than not at all. The phase
// becomes reverted only when the application's files and exposure are
// back; until then it is reverting and the revert can be repeated.
func revertCutover(p *Profile, cp *Checkpoints, out io.Writer) error {
	l := p.Layout()
	j, err := loadAppJournal(l)
	if err != nil {
		return err
	}
	cp.Phase = PhaseReverting
	if err := cp.save(p); err != nil {
		return err
	}
	closeListener := func() error {
		return cp.step(p, out, "revert", "front-door-listener", func() (string, error) {
			if err := composeProjectRun(p.edgeComposeProject(), edgeComposeFile(l, false), out, "up", "-d", "--remove-orphans"); err != nil {
				return "", err
			}
			cp.CutoverDone = false
			return "staging and control only", nil
		})
	}
	restoreApp := func() error {
		return cp.step(p, out, "revert", "application-files", func() (string, error) {
			if err := RevertAppChange(p, out); err != nil {
				return "", err
			}
			return "files and published port restored", nil
		})
	}
	if j != nil && j.ListenerConflict {
		fmt.Fprintf(out, "  the front door's client listener %s holds the application's former port: closing it first\n", p.Customer.FrontDoor.Listen)
		if err := closeListener(); err != nil {
			return fmt.Errorf("revert: %w (the application change is still in place; repeat the revert)", err)
		}
		if err := restoreApp(); err != nil {
			reopen := cp.step(p, out, "revert", "front-door-listener-reopened", func() (string, error) {
				if err := composeProjectRun(p.edgeComposeProject(), edgeComposeFile(l, true), out, "up", "-d", "--remove-orphans"); err != nil {
					return "", err
				}
				cp.CutoverDone = true
				return "clients served through Sentry while the application is not restored", nil
			})
			if reopen != nil {
				return fmt.Errorf("revert: %w; reopening the front door's client listener also failed: %v", err, reopen)
			}
			return fmt.Errorf("revert: %w; the front door serves clients again, repeat the revert after fixing the cause", err)
		}
	} else {
		if err := restoreApp(); err != nil {
			return fmt.Errorf("revert: %w (the front door still serves clients; repeat the revert after fixing the cause)", err)
		}
		if err := closeListener(); err != nil {
			return fmt.Errorf("revert: %w", err)
		}
	}
	cp.Phase, cp.CutoverDone = PhaseReverted, false
	return cp.save(p)
}

// revertPending reports whether a cutover (complete, interrupted or
// partly reverted) may have changed the application or its exposure.
func (cp *Checkpoints) revertPending() bool {
	return cp.CutoverDone || cp.Phase == PhaseCuttingOver || cp.Phase == PhaseReverting
}

// RevertCutover is the operator's rollback of a cutover, and the repeat of
// an incomplete one.
func RevertCutover(p *Profile, out io.Writer) error {
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return err
	}
	defer unlock()
	if err := p.refuseUnresolvedCaptureCheckpoint(); err != nil {
		return err
	}
	return revertCutoverProfile(p, out)
}
func revertCutoverProfile(p *Profile, out io.Writer) error {
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return err
	}
	j, err := loadAppJournal(p.Layout())
	if err != nil {
		return err
	}
	if !cp.revertPending() && j == nil {
		return errors.New("no cutover to revert")
	}
	return revertCutover(p, cp, out)
}

// StopCustomer stops the runtime project; with edge it also stops the
// front door (clients then get no answer). Containers are removed; every
// state directory, key, credential, evidence file and data volume stays.
func StopCustomer(p *Profile, edge bool, out io.Writer) error {
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return err
	}
	defer unlock()
	return stopCustomerProfile(p, edge, out)
}
func stopCustomerProfile(p *Profile, edge bool, out io.Writer) error {
	if err := composeProjectRun(p.composeProject(), composeFile(p), out, "down"); err != nil {
		return err
	}
	if edge {
		cp, _ := LoadCheckpoints(p)
		file := edgeComposeFile(p.Layout(), cp != nil && cp.CutoverDone)
		if err := composeProjectRun(p.edgeComposeProject(), file, out, "down"); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "stopped; state kept in %s\n", p.Layout().Root)
	return nil
}

// AppChangeFromFile reads an approved change plan.
func AppChangeFromFile(path string) (*AppChangePlan, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c AppChangePlan
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("application change plan: %w", err)
	}
	if c.Format != AppChangeFormat || c.Digest != appChangeDigest(&c) {
		return nil, errors.New("application change plan is not a drostctl change plan or was edited after it was computed")
	}
	return &c, nil
}

// SavePlanFile writes a plan for review.
func SavePlanFile(path string, v any) error {
	return writeFile(path, renderJSON(v), 0o600, true)
}

// serviceInputFiles are the files a long-running service reads at start
// (its TLS files are reloaded from the live directory without a restart).
func (p *Profile) serviceInputFiles(svc string) []string {
	l := p.Layout()
	var files []string
	topLevel := func(dir string, keep func(string) bool) {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !e.IsDir() && keep(e.Name()) {
				files = append(files, filepath.Join(dir, e.Name()))
			}
		}
	}
	switch svc {
	case "gateway":
		files = append(files, filepath.Join(l.Config, "gateway.json"))
		topLevel(l.SecretsGateway, func(string) bool { return true })
	case "sizing-collector":
		files = append(files, l.observationPlan())
	case "frontdoor":
		files = append(files, filepath.Join(l.edgeConfig(), "frontdoor.json"), l.frontDoorKey())
		topLevel(l.edgeConfig(), func(n string) bool { return strings.HasPrefix(n, "operator-") })
	case "restoration":
		files = append(files, filepath.Join(l.edgeConfig(), "restoration.json"))
	}
	sort.Strings(files)
	return files
}

// serviceStartedAt returns when an installation's service container last
// started (tests replace it).
var serviceStartedAt = func(installation, svc string) (time.Time, bool) {
	id, err := exec.Command("docker", "ps", "-q", "--filter", "label=ai.drost.sentry.installation="+installation, "--filter", "label=com.docker.compose.service="+svc).Output()
	ids := strings.Fields(string(id))
	if err != nil || len(ids) != 1 {
		return time.Time{}, false
	}
	out, err := exec.Command("docker", "inspect", "--format", "{{.State.StartedAt}}", ids[0]).Output()
	if err != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(out)))
	return t, err == nil
}

// restartIfChanged restarts a service whose start-time inputs changed
// since prepare last recorded them: its configuration is a file that apply
// replaces, and a running container keeps reading the replaced one. A
// container (re)created during this step (since began) already read the
// current files. Without a recorded digest (an installation prepared by
// an earlier drostctl), an input newer than the container's start means it
// runs on older files.
func (p *Profile) restartIfChanged(cp *Checkpoints, project, file, svc string, began time.Time, out io.Writer) (string, error) {
	files := p.serviceInputFiles(svc)
	h := sha256.New()
	var newest time.Time
	for _, f := range files {
		d, _ := fileDigest(f)
		h.Write([]byte(f + "\x00" + d + "\n"))
		if info, err := os.Stat(f); err == nil && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	now := hex.EncodeToString(h.Sum(nil))
	prev := cp.ServiceInputs[svc]
	if cp.ServiceInputs == nil {
		cp.ServiceInputs = map[string]string{}
	}
	cp.ServiceInputs[svc] = now
	started, running := serviceStartedAt(p.Installation, svc)
	if !running || started.After(began) {
		return "", nil
	}
	if (prev != "" && prev != now) || (prev == "" && newest.After(started)) {
		if err := composeProjectRun(project, file, out, "restart", svc); err != nil {
			return "", err
		}
		return svc + " restarted to read its changed configuration", nil
	}
	return "", nil
}
