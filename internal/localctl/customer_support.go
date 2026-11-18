package localctl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/discovery"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/release"
	"github.com/drost-ai/sentry/internal/supportscan"
)

// DoctorCheck is one diagnostic.
type DoctorCheck struct {
	Check  string `json:"check"`
	Status string `json:"status"` // ok | warning | error
	Detail string `json:"detail"`
	Repair string `json:"repair,omitempty"`
}

// CustomerDoctor runs the readiness diagnostics. Every non-ok result names
// a repair from the public documentation.
func CustomerDoctor(p *Profile) []DoctorCheck {
	var out []DoctorCheck
	add := func(check, status, detail, repair string) {
		out = append(out, DoctorCheck{Check: check, Status: status, Detail: detail, Repair: repair})
	}
	// Platform and versions.
	if rep, err := discovery.Discover(context.Background(), discovery.Options{}); err != nil {
		add("docker", "error", err.Error(), "Start Docker Engine and run drostctl as a user allowed to use docker")
	} else {
		e := rep.Eligibility
		switch e.Status {
		case discovery.StatusIneligible:
			add("platform", "error", strings.Join(e.Reasons, "; "), "Run on an eligible host (docs/preview-contract.md#platforms)")
		case discovery.StatusDevelopmentOnly:
			add("platform", "warning", strings.Join(e.Reasons, "; "), "Development only; install on a Linux host or VM with Docker Engine for a supported installation")
		default:
			add("platform", "ok", fmt.Sprintf("%s, Docker %s, Compose %s, %s", e.Platform, rep.Host.DockerVersion, rep.Host.ComposeVersion, rep.Host.HostClass), "")
		}
	}
	// Certificate.
	certPath := filepath.Join(p.Layout().tlsLive(), "server.crt")
	keyPath := filepath.Join(p.Layout().tlsLive(), "server.key")
	if src, _, _, _ := p.customerTLSPaths(); p.Customer.TLS.Source == TLSFiles {
		certPath, keyPath = src, p.Resolve(p.Customer.TLS.KeyFile)
	}
	if pair, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		add("certificate", "error", err.Error(), "Supply a matching certificate and key (tls.cert_file, tls.key_file), then drostctl install plan and prepare")
	} else {
		leaf, _ := x509.ParseCertificate(pair.Certificate[0])
		left := time.Until(leaf.NotAfter)
		switch {
		case left <= 0:
			add("certificate", "error", "expired "+leaf.NotAfter.Format(time.RFC3339), "Replace the certificate files, then drostctl install plan and prepare (docs/customer-installation.md#rotate-certificates)")
		case left < 14*24*time.Hour:
			add("certificate", "warning", fmt.Sprintf("expires in %s (%s)", left.Round(time.Hour), leaf.NotAfter.Format(time.RFC3339)), "Rotate before expiry (docs/customer-installation.md#rotate-certificates)")
		case leaf.VerifyHostname(p.Customer.Application.Hostname) != nil:
			add("certificate", "error", "does not cover "+p.Customer.Application.Hostname, "Use a certificate whose names include the application's hostname")
		default:
			add("certificate", "ok", fmt.Sprintf("covers %s, expires %s", p.Customer.Application.Hostname, leaf.NotAfter.Format("2006-01-02")), "")
		}
		if _, _, ca, _ := p.customerTLSPaths(); ca != "" {
			if data, err := os.ReadFile(ca); err == nil {
				pool := x509.NewCertPool()
				pool.AppendCertsFromPEM(data)
				inter := x509.NewCertPool()
				for _, c := range pair.Certificate[1:] {
					if ic, err := x509.ParseCertificate(c); err == nil {
						inter.AddCert(ic)
					}
				}
				if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, DNSName: p.Customer.Application.Hostname}); err != nil {
					add("certificate-chain", "error", err.Error(), "tls.ca_file must hold the CA that issued the certificate (probes and verify trust it)")
				}
			}
		}
	}
	if info, err := os.Stat(keyPath); err == nil && info.Mode().Perm()&0o077 != 0 {
		add("certificate-key-permissions", "error", keyPath+" is readable by group or others", "chmod 600 the key file")
	}
	// Ports and listeners.
	cp, _ := LoadCheckpoints(p)
	listens := map[string]string{"platform API": p.Platform.Listen, "front door control": p.Customer.FrontDoor.ControlListen, "front door staging": p.Customer.FrontDoor.StagingListen}
	if p.observing() {
		delete(listens, "platform API")
	}
	if cp != nil && cp.CutoverDone {
		listens["front door clients"] = p.Customer.FrontDoor.Listen
	}
	owned := p.ownedPublishedPorts()
	for name, addr := range listens {
		_, port, _ := net.SplitHostPort(addr)
		if !owned[port] {
			if c, err := net.DialTimeout("tcp", dialable(addr), time.Second); err == nil {
				c.Close()
				add("port "+name, "error", addr+" is answered by something other than this installation", "Free the port or choose another in the profile (front_door / platform), then plan and prepare")
			} else {
				add("port "+name, "warning", addr+" is not listening", "Start the installation: drostctl install prepare")
			}
			continue
		}
		add("port "+name, "ok", addr, "")
	}
	if cp != nil && !cp.CutoverDone {
		_, port, _ := net.SplitHostPort(p.Customer.FrontDoor.Listen)
		if c, err := net.DialTimeout("tcp", dialable(p.Customer.FrontDoor.Listen), time.Second); err == nil {
			c.Close()
			pub, _ := p.publishedAppPorts()
			held := false
			for _, b := range pub {
				held = held || strings.HasSuffix(b, ":"+port)
			}
			detail := p.Customer.FrontDoor.Listen + " is in use"
			if held {
				detail += " by the application itself: cutover removes that binding first"
				add("port front door clients", "ok", detail, "")
			} else {
				add("port front door clients", "error", detail+" by another process", "Free the port or choose another front_door.listen before cutover")
			}
		}
	}
	// The application through the path clients use.
	if cp != nil && (cp.Phase == PhasePrepared || cp.Phase == PhaseCutover) {
		addr := p.Customer.FrontDoor.StagingListen
		if cp.CutoverDone {
			addr = p.Customer.FrontDoor.Listen
		}
		if c, err := p.customerClient(addr, 5*time.Second); err == nil {
			if resp, err := c.Get(p.appURL(p.adapterHealth())); err != nil {
				add("application-path", "error", "no answer through "+addr+": "+err.Error(), "Check the front door and the gateway (drostctl install status); to serve clients during a Sentry outage see docs/customer-installation.md#emergency-restoration")
			} else {
				resp.Body.Close()
				status := "ok"
				if resp.StatusCode >= 500 {
					status = "error"
				}
				add("application-path", status, fmt.Sprintf("%s answered %d through %s", p.adapterHealth(), resp.StatusCode, addr), map[bool]string{true: "Check the application's own health", false: ""}[status == "error"])
			}
		}
	}
	// Origin exposure.
	if pub, err := p.publishedAppPorts(); err != nil {
		add("application", "error", err.Error(), "Start the application's Compose project")
	} else if cp != nil && cp.CutoverDone && len(pub) > 0 {
		add("origin-exposure", "error", "the application publishes its HTTP port around Sentry: "+strings.Join(pub, ", "), "Apply the reviewed application change (drostctl install app-change, cutover) or remove the published port")
	} else if cp != nil && cp.CutoverDone {
		add("origin-exposure", "ok", "no published HTTP port of the application", "")
	} else if len(pub) > 0 {
		add("origin-exposure", "warning", "published around Sentry until cutover: "+strings.Join(pub, ", "), "drostctl install app-change, then cutover")
	}
	// Database durability.
	if p.composePostgres() {
		args := []string{"compose", "--project-name", p.composeProject(), "-f", composeFile(p), "--env-file", os.DevNull, "exec", "-T", "postgres", "psql", "-At", "-U", composePGOwner, "-d", composePGDatabase,
			"-c", "select current_setting('fsync'), current_setting('full_page_writes'), current_setting('synchronous_commit')"}
		cmd := exec.Command("docker", args...)
		cmd.Env = composeEnviron(os.Environ())
		if o, err := cmd.Output(); err != nil {
			add("database-durability", "warning", "could not read PostgreSQL settings: "+err.Error(), "Check the postgres service: drostctl install status")
		} else if v := strings.TrimSpace(string(o)); v != "on|on|on" {
			add("database-durability", "error", "fsync|full_page_writes|synchronous_commit = "+v, "Restore durable PostgreSQL settings; the platform refuses non-durable commits")
		} else {
			add("database-durability", "ok", "fsync, full_page_writes and synchronous_commit on", "")
		}
	}
	// Storage pressure.
	if free, err := freeDiskGiB(p.Layout().Root); err == nil {
		switch {
		case free < 5:
			add("storage", "error", fmt.Sprintf("%.1f GiB free under %s", free, p.Layout().Root), "Free space or move the state directory; evidence admission stops before the disk fills")
		case free < 20:
			add("storage", "warning", fmt.Sprintf("%.1f GiB free under %s", free, p.Layout().Root), "Plan more space or a retention policy (docs/custody-operations.md)")
		default:
			add("storage", "ok", fmt.Sprintf("%.1f GiB free", free), "")
		}
	}
	// Stale plans and interrupted steps.
	if cp != nil {
		if s := cp.unknownOutcome(); s != nil {
			add("interrupted-step", "error", s.Operation+"/"+s.Name+" started "+s.At.Format(time.RFC3339)+" without an outcome", "Run the same drostctl install command again; it checks the state and completes the step")
		}
	}
	if st, err := CustomerStatus(p); err == nil {
		if st.Install.ProfileDrift || len(st.Install.ArtifactDrift) > 0 {
			add("plan", "error", fmt.Sprintf("profile drift %v, changed inputs %v", st.Install.ProfileDrift, st.Install.ArtifactDrift), "drostctl install plan -out plan.json, review, then drostctl install prepare -plan plan.json")
		} else {
			add("plan", "ok", "running the applied plan "+shortDigest(st.Install.PlanDigest), "")
		}
		if st.Traffic.FrontDoorMode == "unreachable" {
			add("front-door", "error", "control listener unreachable", "Start the edge project: drostctl install prepare (or docker compose -p "+p.edgeComposeProject()+" ps)")
		} else if st.Restoration.Active != "" {
			add("front-door", "warning", "operator restoration open: "+st.Restoration.Active, "End it when the gateway is back: drostctl emergency end")
		} else if len(st.Traffic.GatewaysDown) > 0 {
			add("front-door", "error", "cannot reach "+strings.Join(st.Traffic.GatewaysDown, ", "), "Check the gateway (drostctl install status); if clients must be served now, see docs/customer-installation.md#emergency-restoration")
		} else {
			add("front-door", "ok", "mode "+st.Traffic.FrontDoorMode+", restoration path "+st.Restoration.Destination, "")
		}
		switch {
		case st.Restoration.Reconciliation == "":
		case strings.HasPrefix(st.Restoration.Reconciliation, "not available"), strings.HasPrefix(st.Restoration.Reconciliation, "unknown"):
			add("coverage-reconciliation", "warning", st.Restoration.Reconciliation, "Keep the front door audit log; reconcile it when the platform supports it (drostctl emergency reconcile)")
		case len(st.Restoration.CoverageNotRestored) > 0 && st.Restoration.Active == "":
			add("coverage-reconciliation", "error", "coverage not restored on the platform: "+strings.Join(st.Restoration.CoverageNotRestored, "; "), "drostctl emergency reconcile -profile PROFILE (docs/customer-installation.md#emergency-restoration)")
		default:
			add("coverage-reconciliation", "ok", st.Restoration.Reconciliation, "")
		}
		for _, c := range st.Components {
			if c.Status == "degraded" {
				add("platform:"+c.Component, "warning", c.Detail, "See docs/customer-installation.md#status")
			}
		}
	}
	return out
}

func shortDigest(d string) string {
	if len(d) > 16 {
		return d[:16]
	}
	return d
}

func dialable(addr string) string {
	host, port, _ := net.SplitHostPort(addr)
	if host == "0.0.0.0" || host == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// ownedPublishedPorts lists host ports published by this installation's
// containers.
func (p *Profile) ownedPublishedPorts() map[string]bool {
	out := map[string]bool{}
	o, err := exec.Command("docker", "ps", "--filter", "label=ai.drost.sentry.installation="+p.Installation, "--format", "{{.Ports}}").Output()
	if err != nil {
		return out
	}
	re := regexp.MustCompile(`:(\d+)->`)
	for _, m := range re.FindAllStringSubmatch(string(o), -1) {
		out[m[1]] = true
	}
	return out
}

// SupportBundleFormat identifies a support bundle's index.
const SupportBundleFormat = "drost.sentry.support-bundle.v1"

// redactLine drops log lines that could carry credentials.
var redactLine = regexp.MustCompile(`(?i)(authorization|bearer|token|password|passwd|secret|private key|dsn|cookie|set-cookie|seed)`)

// SupportBundle writes a support bundle: an allowlist of summaries
// (status, doctor, checkpoints, the applied plan, the profile, generated
// configurations and manifests, a release summary, container state and
// bounded, redacted logs). Nothing under the secret, key, state or
// application-change directories is ever read into it. Before it is kept,
// the bundle is scanned for every secret the installation holds and for
// key and token formats; any finding deletes it.
func SupportBundle(p *Profile, outPath string, logLines int) ([]supportscan.Finding, error) {
	if logLines <= 0 || logLines > 2000 {
		logLines = 400
	}
	l := p.Layout()
	entries := map[string][]byte{}
	addJSON := func(name string, v any) {
		data, _ := json.MarshalIndent(v, "", "  ")
		entries[name] = append(data, '\n')
	}
	if st, err := CustomerStatus(p); err == nil {
		addJSON("status.json", st)
	}
	addJSON("doctor.json", CustomerDoctor(p))
	if cp, err := LoadCheckpoints(p); err == nil {
		addJSON("checkpoints.json", cp)
	}
	for name, path := range map[string]string{
		"plan.json":                            filepath.Join(l.Root, "plan.json"),
		"profile.json":                         p.Path(),
		"generated/platform.json":              filepath.Join(l.Config, "platform.json"),
		"generated/gateway.json":               filepath.Join(l.Config, "gateway.json"),
		"generated/frontdoor.json":             filepath.Join(l.edgeConfig(), "frontdoor.json"),
		"generated/restoration.json":           filepath.Join(l.edgeConfig(), "restoration.json"),
		"generated/runtime-compose.json":       composeFile(p),
		"generated/edge-compose.prepared.json": edgeComposeFile(l, false),
		"generated/edge-compose.cutover.json":  edgeComposeFile(l, true),
		"frontdoor-receipt-key.json":           l.frontDoorPublic(),
	} {
		if data, err := os.ReadFile(path); err == nil {
			entries[name] = data
		}
	}
	if r, err := p.release(); err == nil {
		m := r.Verified.Manifest
		addJSON("release.json", map[string]any{"version": m.Version, "class": m.Publisher.Class, "class_note": release.ClassNote(m.Publisher.Class), "source": m.Source, "manifest_sha256": r.Verified.Digest,
			"runtime_image": r.Runtime.Image, "edge_image": r.Edge.Image})
	}
	if rep, err := discovery.Discover(context.Background(), discovery.Options{Project: p.Customer.Application.Project}); err == nil {
		addJSON("discovery.json", rep)
	}
	var containers []string
	if o, err := exec.Command("docker", "ps", "-a", "--filter", "label=ai.drost.sentry.installation="+p.Installation, "--format", "{{.Names}}").Output(); err == nil {
		containers = strings.Fields(string(o))
	}
	if o, err := exec.Command("docker", "ps", "-a", "--filter", "label=ai.drost.sentry.installation="+p.Installation, "--format", "{{.Names}} {{.Image}} {{.Status}} {{.Ports}}").Output(); err == nil {
		entries["containers.txt"] = o
	}
	for _, c := range containers {
		o, _ := exec.Command("docker", "logs", "--tail", fmt.Sprint(logLines), c).CombinedOutput()
		var b bytes.Buffer
		sc := bufio.NewScanner(bytes.NewReader(o))
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		dropped := 0
		for sc.Scan() {
			line := sc.Text()
			if redactLine.MatchString(line) {
				dropped++
				continue
			}
			if len(line) > 2048 {
				line = line[:2048] + " [truncated]"
			}
			b.WriteString(line + "\n")
		}
		fmt.Fprintf(&b, "[drostctl: %d lines withheld because they could carry credentials]\n", dropped)
		entries["logs/"+c+".log"] = b.Bytes()
	}
	addJSON("index.json", map[string]any{"format": SupportBundleFormat, "installation": p.Installation, "created_at": time.Now().UTC(),
		"excluded": []string{"secrets, keys, tokens, passwords and connection strings", "evidence, catalog, spool and archive contents", "the front door audit log (client addresses)", "application files and their backups", "log lines that could carry credentials"}})
	files := make([]release.File, 0, len(entries))
	for name, data := range entries {
		files = append(files, release.File{Path: "support/" + name, Mode: 0o600, Data: data})
	}
	if _, err := os.Stat(outPath); err == nil {
		return nil, fmt.Errorf("%s exists", outPath)
	}
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	err = release.WriteTarGz(f, files, time.Now().UTC().Truncate(time.Second))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(outPath)
		return nil, err
	}
	seeds, err := p.secretSeeds()
	if err != nil {
		os.Remove(outPath)
		return nil, err
	}
	findings, err := supportscan.Scan([]string{outPath}, seeds)
	if err != nil || len(findings) > 0 {
		os.Remove(outPath)
		if err == nil {
			err = errors.New("the bundle contained secret material and was deleted")
		}
		return findings, err
	}
	return nil, nil
}

// secretSeeds are the installation's secret values: every file under the
// secret directories and the keys outside them.
func (p *Profile) secretSeeds() ([]supportscan.Seed, error) {
	l := p.Layout()
	var seeds []supportscan.Seed
	for _, dir := range []string{filepath.Join(l.Root, "secrets"), l.edgeKeys(), l.tlsLive()} {
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		s, err := supportscan.SeedsFromDir(dir)
		if err != nil {
			return nil, err
		}
		for _, seed := range s {
			// Public material is not a secret.
			if strings.HasSuffix(seed.Name, ".crt") || strings.HasSuffix(seed.Name, ".pem") || strings.HasSuffix(seed.Name, ".sha256") || strings.HasSuffix(seed.Name, ".grant.json") {
				if !bytes.Contains(seed.Value, []byte("PRIVATE KEY")) {
					continue
				}
			}
			if b, _ := pem.Decode(seed.Value); b != nil && strings.Contains(b.Type, "CERTIFICATE") {
				continue
			}
			// A public key document (the front door receipt key the
			// platform reconciles against) is public by definition.
			var doc struct {
				Format string `json:"format"`
			}
			if json.Unmarshal(seed.Value, &doc) == nil && doc.Format == emergency.FormatPublicKey {
				continue
			}
			seeds = append(seeds, seed)
		}
	}
	return seeds, nil
}
