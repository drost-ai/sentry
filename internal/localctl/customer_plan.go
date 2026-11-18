package localctl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/release"
)

// CustomerPlan is the customer-specific part of a plan: everything the
// customer reviews before prepare and, separately, before cutover.
type CustomerPlan struct {
	Revision    int                 `json:"profile_revision"`
	Owner       string              `json:"profile_owner"`
	Release     CustomerReleasePlan `json:"release"`
	Adapter     map[string]string   `json:"adapter"`
	Application CustomerAppPlan     `json:"application"`
	FrontDoor   CustomerFrontPlan   `json:"front_door"`
	TLS         map[string]string   `json:"tls"`
	Projects    map[string]string   `json:"compose_projects"`
	Ownership   CustomerOwnership   `json:"ownership"`
	Privileges  []string            `json:"privileges"`
	Prepare     []string            `json:"prepare_steps"`
	Cutover     []string            `json:"cutover_steps"`
	Rollback    []string            `json:"rollback_steps"`
	Downtime    string              `json:"downtime"`
	// ReleaseChange describes an upgrade or rollback of a prepared
	// installation (nil for a first installation or the same release).
	ReleaseChange *ReleaseChange `json:"release_change,omitempty"`
	Coverage      []string       `json:"coverage_limits"`
	Grants        []string       `json:"standing_grants"`
	// Dependencies are the pinned third-party components, how they are
	// acquired and who owns them (CP-03).
	Dependencies []string `json:"dependencies"`
}

// CustomerReleasePlan identifies the verified release.
type CustomerReleasePlan struct {
	Version        string `json:"version"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Publisher      string `json:"publisher"`
	Class          string `json:"class"`
	ClassNote      string `json:"class_note"`
	SourceCommit   string `json:"source_commit"`
	Arch           string `json:"arch"`
	RuntimeImage   string `json:"runtime_image"`
	RuntimeID      string `json:"runtime_image_config"`
	EdgeImage      string `json:"edge_image"`
	EdgeID         string `json:"edge_image_config"`
}

// CustomerAppPlan is the application integration.
type CustomerAppPlan struct {
	Project      string            `json:"compose_project"`
	Service      string            `json:"service"`
	Upstream     string            `json:"upstream"`
	Network      string            `json:"network"`
	Hostname     string            `json:"hostname"`
	ComposeFiles map[string]string `json:"compose_files_sha256"`
	Change       string            `json:"application_change"`
	Settings     []string          `json:"application_settings"`
}

// CustomerFrontPlan is the front door placement.
type CustomerFrontPlan struct {
	ClientsConnect string   `json:"clients_connect_after_cutover"`
	Staging        string   `json:"staging_before_cutover"`
	Control        string   `json:"control"`
	Subnet         string   `json:"edge_subnet"`
	Address        string   `json:"front_door_address"`
	TrustedSender  string   `json:"gateway_trusted_sender"`
	OperatorKeys   []string `json:"operator_key_ids"`
	ClientNetworks []string `json:"client_networks,omitempty"`
	ReceiptKey     string   `json:"receipt_key"`
}

// CustomerOwnership separates what the installation owns from what it only
// uses.
type CustomerOwnership struct {
	Owned     []string `json:"owned"`
	Joined    []string `json:"joined_not_owned"`
	Changed   []string `json:"changed_only_by_reviewed_change_plan"`
	Untouched []string `json:"untouched"`
}

func (p *Profile) customerPlan() (*CustomerPlan, error) {
	r, err := p.release()
	if err != nil {
		return nil, err
	}
	cp, l := p.Customer, p.Layout()
	m := r.Verified.Manifest
	fd, _ := p.frontDoorAddr()
	out := &CustomerPlan{Revision: cp.Revision, Owner: cp.Owner,
		Release: CustomerReleasePlan{Version: m.Version, ManifestSHA256: r.Verified.Digest, Publisher: m.Publisher.ID, Class: m.Publisher.Class,
			ClassNote: release.ClassNote(m.Publisher.Class), SourceCommit: m.Source.Commit, Arch: r.Arch,
			RuntimeImage: r.Runtime.Image.Reference, RuntimeID: r.Runtime.Image.ConfigDigest, EdgeImage: r.Edge.Image.Reference, EdgeID: r.Edge.Image.ConfigDigest},
		Projects: map[string]string{"runtime": p.composeProject(), "edge": p.edgeComposeProject(), "application": cp.Application.Project},
	}
	if cp, err := LoadCheckpoints(p); err == nil {
		if out.ReleaseChange, err = p.releaseChange(cp); err != nil {
			return nil, err
		}
	}
	if out.Dependencies, err = p.dependencyPlan(); err != nil {
		return nil, err
	}
	if p.CustodyRuntime != "" && !p.releaseReads(p.custodyRuntimeFeature()) {
		return nil, errors.New("the selected release does not support the requested custody runtime")
	}
	if p.GroupRetention != nil && !p.releaseReads(platformFeatureGroupRetention) {
		return nil, errors.New("the selected release does not support group retention settings")
	}
	if p.IncidentProtectionSeconds != 0 && !p.releaseReads(platformFeatureIncidentProtect) {
		return nil, errors.New("the selected release does not support the incident protection horizon setting")
	}
	if p.Metadata != nil && !p.releaseReads(platformFeatureMetadata) {
		return nil, errors.New("the selected release does not support metadata history settings")
	}
	if p.postgres() != nil && !p.releaseReads(platformFeatureCatalogBootstrap) {
		return nil, errors.New("the selected release does not support owned catalog bootstrap and upgrade coordination")
	}

	if cp.TLS.ClientAuth == "require" && !p.releaseReads(platformFeatureProbeClient) {
		return nil, fmt.Errorf("tls.client_auth require: release %s's platform cannot present a client certificate to its verification probes (its manifest does not list %s), so no control could be verified; use a later release", m.Version, platformFeatureProbeClient)
	}
	if a := p.adapter; a != nil {
		out.Adapter = map[string]string{"ref": a.Ref(), "owner": a.Owner, "sha256": a.Digest()}
		out.Application.Settings = a.ApplicationSettings
	}
	files := map[string]string{}
	for _, f := range cp.Application.ComposeFiles {
		if d, err := fileDigest(f); err == nil {
			files[f] = d
		} else {
			files[f] = "unreadable: " + err.Error()
		}
	}
	out.Application = CustomerAppPlan{Project: cp.Application.Project, Service: cp.Application.Service, Network: cp.Application.Network,
		Upstream: p.customerAddresses().UpstreamURL, Hostname: cp.Application.Hostname, ComposeFiles: files, Settings: out.Application.Settings,
		Change: "removing the service's published HTTP port is a separate application change plan (drostctl install app-change), bound to these file digests and approved on its own; nothing in the application's files is changed by prepare"}
	out.FrontDoor = CustomerFrontPlan{ClientsConnect: cp.FrontDoor.Listen, Staging: cp.FrontDoor.StagingListen, Control: cp.FrontDoor.ControlListen,
		Subnet: cp.FrontDoor.Subnet, Address: fd.String(), TrustedSender: fd.String() + "/32", OperatorKeys: p.operatorKeyIDs(), ClientNetworks: cp.FrontDoor.ClientNetworks,
		ReceiptKey: "generated at apply; its public key is written to " + l.frontDoorPublic()}
	if pk, err := emergency.LoadPublicKey(l.frontDoorPublic()); err == nil {
		out.FrontDoor.ReceiptKey = pk.KeyID
	}
	cert, _, ca, clientCA := p.customerTLSPaths()
	out.TLS = map[string]string{"terminates": "the Sentry gateway (normal path) and the restoration path (operator activation only)", "source": cp.TLS.Source,
		"certificate": cert, "issuing_ca": ca, "client_auth": cp.TLS.ClientAuth, "min_version": cp.TLS.MinVersion, "http2": fmt.Sprint(cp.TLS.HTTP2)}
	if clientCA != "" {
		out.TLS["client_ca"] = clientCA
	}
	if cp.TLS.ClientAuth == "require" {
		out.TLS["probe_client_certificate"] = l.probeClientCert() + " (presented by Sentry's verification probes on the client path)"
	}
	if cp.TLS.Source == TLSLocalCA {
		out.TLS["note"] = "local test CA issued by drostctl: evaluation only, not for production clients"
	}
	if names, err := certNames(cert); err == nil {
		out.TLS["certificate_names"] = strings.Join(names, ",")
	}
	out.Ownership = CustomerOwnership{
		Owned: []string{"Compose project " + p.composeProject() + " (platform, gateway" + map[bool]string{true: ", postgres", false: ""}[p.composePostgres()] + ")",
			"Compose project " + p.edgeComposeProject() + " (frontdoor, restoration)", "network " + p.runtimeNetworkName(), "network " + p.edgeNetworkName() + " (" + cp.FrontDoor.Subnet + ")",
			"state directory " + l.Root + " (keys, credentials, configuration, evidence)"},
		Joined:    []string{"network " + cp.Application.Network + " (the gateway and the restoration path attach; the network and its other members are not changed)"},
		Changed:   []string{"the application's Compose files, only through an approved application change plan, with a byte-exact backup restored on rollback"},
		Untouched: []string{"the application's containers, images, volumes and data", "other Compose projects, containers, networks and volumes", "host firewall, DNS, systemd, certificates and cloud resources"},
	}
	for _, n := range cp.FrontDoor.ClientNetworks {
		out.Ownership.Joined = append(out.Ownership.Joined, "network "+n+" (the front door attaches so its members reach it directly)")
	}
	if p.composePostgres() {
		out.Ownership.Owned = append(out.Ownership.Owned, "PostgreSQL data volume (installation data: kept by stop, rollback and uninstall)")
	}
	out.Privileges = []string{
		"docker: the installing user runs docker and docker compose (equivalent to root on this host)",
		"every Sentry container runs as the installing user's uid:gid, read-only, with no capabilities and no privilege escalation",
		"host ports: " + p.Platform.Listen + " (platform API, loopback), " + cp.FrontDoor.ControlListen + " (front door control, loopback), " + cp.FrontDoor.StagingListen + " (staging, loopback), and at cutover " + cp.FrontDoor.Listen + " (clients)",
	}
	if slice := cp.cgroupParent(); slice != "" {
		out.Privileges = append(out.Privileges, "resources: every Sentry container of both projects runs in the systemd slice "+slice+" (cgroup_parent); its CPU, memory and swap limits are the slice's, which the operator created and manages outside Sentry")
	}
	out.Prepare = []string{
		"load the verified runtime and edge images (drostctl release load semantics) if the engine does not hold them",
		"acquire and verify the pinned third-party components listed under dependencies (by digest; never a tag or a later version)",
		"start " + p.edgeComposeProject() + ": front door on the staging and control ports only, restoration path idle",
		"start " + p.composeProject() + ": platform, then reconcile principals, target configuration and standing grants, then the gateway",
		"verify through the staging port: TLS by the gateway, the application answers, evidence committed, client identity from the front door's PROXY v2",
	}
	out.Cutover = []string{
		"apply the approved application change plan (remove the published HTTP port) and recreate only the application service",
		"recreate the front door with the client listener " + cp.FrontDoor.Listen,
		"verify through the client listener and check that no published port of the application remains",
		"on any failure: restore the application's Compose files byte for byte, recreate the service with its prior exposure, and remove the client listener; evidence and data are kept",
	}
	out.Rollback = []string{
		"application: restore the backed-up Compose files (only if they still match the approved change) and recreate the service",
		"front door: back to the staging rendering (no client listener)",
		"Sentry: drostctl install stop keeps every key, credential, evidence and data volume; removal is drostctl install remove",
	}
	out.Downtime = "Between removing the application's published port and the front door taking client traffic, new connections to the old port fail (seconds when the ports differ; the same when they are equal, in the other order). Established connections to the old port end when the service is recreated."
	out.Coverage = []string{
		"captured: HTTP/1.1 and HTTP/2 over TLS through the front door and gateway, WebSocket over HTTP/1.1, streaming responses",
		"not captured: traffic on the restoration path while an operator activation is open (recorded by the front door as coverage loss)",
		"not covered: other published ports of the application, non-HTTP protocols, anything reaching the application from inside its network",
		"single host: host or front door failure is not survived; evidence is local custody" + map[bool]string{true: " with a same-host local archive (not off-host)", false: ""}[p.Archive != nil],
	}
	if p.observing() {
		out.Ownership.Owned = []string{
			"Compose project " + p.composeProject() + " (gateway, sizing collector)",
			"Compose project " + p.edgeComposeProject() + " (frontdoor, restoration)",
			"network " + p.edgeNetworkName() + " (" + cp.FrontDoor.Subnet + ")",
			"state directory " + l.Root + " (keys, configuration, private aggregate store)",
		}
		out.Privileges[2] = "host ports: " + cp.FrontDoor.ControlListen + " (control, loopback), " +
			cp.FrontDoor.StagingListen + " (staging, loopback), and at cutover " + cp.FrontDoor.Listen + " (clients)"
		out.Prepare = []string{
			"load the verified runtime and edge images",
			"start the front door, restoration path, observing gateway, and private collector",
			"verify TLS and application forwarding through the staging listener",
		}
		out.Coverage = []string{
			"observed: normal HTTP forwarding and private minute aggregates; capture and authority disabled",
			"restoration: independent signed lifecycle and summarized restored connections",
		}
		return out, nil
	}
	for _, c := range p.Clients {
		item := c.Name + " (" + c.Role + ")"
		if c.Grant != nil {
			item += ": " + strings.Join(c.Grant.Capabilities, ", ")
		}
		out.Grants = append(out.Grants, item)
	}
	sort.Strings(out.Grants)
	return out, nil
}

// certNames lists the DNS names of the first certificate in a PEM file.
func certNames(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, errors.New("no PEM certificate")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, err
	}
	return c.DNSNames, nil
}

// customerProcesses are the commands prepare runs.
func (p *Profile) customerProcesses() []PlannedProcess {
	l := p.Layout()
	platformListen := []string{p.Platform.Listen}
	if p.observing() {
		platformListen = nil
	}
	return []PlannedProcess{
		{Name: "edge", Binary: "docker", Args: []string{"compose", "--project-name", p.edgeComposeProject(), "-f", edgeComposeFile(l, false), "--env-file", os.DevNull, "up", "-d"},
			Listen: []string{p.Customer.FrontDoor.StagingListen, p.Customer.FrontDoor.ControlListen}},
		{Name: "runtime", Binary: "docker", Args: []string{"compose", "--project-name", p.composeProject(), "-f", composeFile(p), "--env-file", os.DevNull, "up", "-d"},
			Listen: platformListen},
	}
}

// applyCustomer creates the customer-only state: directories, the front
// door's own receipt key and its public half, and (local_ca) a server
// certificate for the application's name.
func (p *Profile) applyCustomer(created func(kind, path string)) error {
	l := p.Layout()
	for _, d := range l.customerDirs() {
		if _, err := os.Stat(d); errors.Is(err, os.ErrNotExist) {
			if err := os.MkdirAll(d, 0o700); err != nil {
				return err
			}
			created("dir", d)
		}
	}
	if _, err := os.Stat(l.frontDoorKey()); errors.Is(err, os.ErrNotExist) {
		if _, err := emergency.GenerateKey(emergency.RoleFrontDoor, l.frontDoorKey()); err != nil {
			return err
		}
		created("key", l.frontDoorKey())
	}
	s, err := emergency.LoadKey(emergency.RoleFrontDoor, l.frontDoorKey())
	if err != nil {
		return err
	}
	pub := renderJSON(s.Public())
	if have, err := os.ReadFile(l.frontDoorPublic()); err != nil || string(have) != string(pub) {
		if err := writeFile(l.frontDoorPublic(), pub, 0o644, true); err != nil {
			return err
		}
		created("public-key", l.frontDoorPublic())
	}
	if have, err := os.ReadFile(l.platformFrontDoorKey()); err != nil || string(have) != string(pub) {
		if err := writeFile(l.platformFrontDoorKey(), pub, 0o600, true); err != nil {
			return err
		}
		created("public-key", l.platformFrontDoorKey())
	}
	if p.Customer.TLS.Source == TLSLocalCA {
		if err := os.MkdirAll(l.edgeTLSDir(), 0o700); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(l.edgeCAKey()), 0o700); err != nil {
			return err
		}
		ca, caKey, err := loadOrIssueCA(l, created)
		if err != nil {
			return err
		}
		cert, key, _, _ := p.customerTLSPaths()
		if _, err := os.Stat(cert); errors.Is(err, os.ErrNotExist) {
			if err := issueServerFor(ca, caKey, cert, key, []string{p.Customer.Application.Hostname, "localhost"}); err != nil {
				return err
			}
			created("tls", cert)
		}
		if auth := p.Customer.TLS.ClientAuth; auth == "request" || auth == "require" {
			if _, err := os.Stat(l.edgeClientCert()); errors.Is(err, os.ErrNotExist) {
				if err := issueLeaf(ca, caKey, l.edgeClientCert(), l.edgeClientKey(), false); err != nil {
					return err
				}
				created("tls", l.edgeClientCert())
			}
		}
		if p.Customer.TLS.ClientAuth == "require" {
			// The platform's verification probes reach the client path
			// and must present a certificate the client CA accepts.
			if _, err := os.Stat(l.probeClientCert()); errors.Is(err, os.ErrNotExist) {
				if err := issueLeaf(ca, caKey, l.probeClientCert(), l.probeClientKey(), false); err != nil {
					return err
				}
				created("tls", l.probeClientCert())
			}
		}
		data, err := os.ReadFile(l.edgeCA())
		if err != nil {
			return err
		}
		if have, err := os.ReadFile(l.customerProbeCA()); err != nil || string(have) != string(data) {
			if err := writeFile(l.customerProbeCA(), data, 0o600, true); err != nil {
				return err
			}
			created("ca", l.customerProbeCA())
		}
	}
	return nil
}

// issueServerFor issues a server certificate for names from the local
// test CA.
func issueServerFor(ca *x509.Certificate, caKey *ecdsa.PrivateKey, certPath, keyPath string, names []string) error {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: serial(), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		Subject: pkix.Name{CommonName: names[0] + " (drostctl local test CA, not for production)"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: names}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	if err := writeFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600, false); err != nil {
		return err
	}
	return writeFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600, false)
}
