package localctl

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/drost-ai/sentry/internal/adapters"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/discovery"
)

// DraftOptions are the customer's explicit choices for a profile draft.
// Everything not chosen comes from discovery or a documented default, and
// the draft explains each value's source.
type DraftOptions struct {
	Installation   string
	Owner          string
	Project        string
	Service        string
	Network        string
	Port           int
	Hostname       string
	ClientPort     int
	Listen         string
	StagingListen  string
	ControlListen  string
	PlatformListen string
	Subnet         string
	ReleaseDir     string
	TrustPolicy    string
	OperatorKeys   []string
	TLSSource      string
	CertFile       string
	KeyFile        string
	CAFile         string
	ClientAuth     string
	ClientCAFile   string
	MinTLS         string
	HTTP2          bool
	CapturePolicy  string
	Catalog        string
	Adapter        string
}

// Explanation says where one profile value came from.
type Explanation struct {
	Field  string `json:"field"`
	Value  string `json:"value"`
	Source string `json:"source"` // discovered | chosen | default | adapter
	Why    string `json:"why"`
}

// Draft is a drafted customer profile and its explanation.
type Draft struct {
	Profile      CustomerProfile        `json:"profile"`
	Explanations []Explanation          `json:"explanation"`
	Confirm      []string               `json:"confirm_before_plan"`
	Diagnostics  []discovery.Diagnostic `json:"diagnostics"`
}

// ErrDraftRefused means the choices or the discovered facts cannot make a
// supported profile; the draft names each reason.
var ErrDraftRefused = errors.New("no supported profile can be drafted")

// DraftCustomerProfile drafts a profile from a discovery report and the
// customer's choices. It never picks a lower-coverage topology to make a
// draft succeed: an unsupported fact or a missing required choice refuses.
func DraftCustomerProfile(rep *discovery.Report, o DraftOptions) (*Draft, error) {
	d := &Draft{Diagnostics: []discovery.Diagnostic{}}
	var refusals []string
	explain := func(field, value, source, why string) {
		d.Explanations = append(d.Explanations, Explanation{Field: field, Value: value, Source: source, Why: why})
	}
	refuse := func(format string, args ...any) { refusals = append(refusals, fmt.Sprintf(format, args...)) }

	var proj *discovery.Project
	for i := range rep.Projects {
		if rep.Projects[i].Name == o.Project {
			proj = &rep.Projects[i]
		}
	}
	for _, diag := range rep.Diagnostics {
		if diag.Subject == "host" || diag.Subject == o.Project || strings.HasPrefix(diag.Subject, o.Project+"/") {
			d.Diagnostics = append(d.Diagnostics, diag)
			if (diag.Severity == "unsupported" || diag.Severity == "error") && (diag.Subject == "host" || o.Service == "" || diag.Subject == o.Project || diag.Subject == o.Project+"/"+o.Service) {
				refuse("%s: %s", diag.Code, diag.Message)
			}
		}
	}
	if proj == nil {
		refuse("Compose project %q was not discovered (run drostctl discover -project NAME)", o.Project)
		return d, fmt.Errorf("%w:\n  %s", ErrDraftRefused, strings.Join(refusals, "\n  "))
	}
	if proj.Installation != "" {
		refuse("project %s belongs to Sentry installation %s; name the application's own project", proj.Name, proj.Installation)
	}
	var svc *discovery.Service
	switch {
	case o.Service != "":
		for i := range proj.Services {
			if proj.Services[i].Name == o.Service {
				svc = &proj.Services[i]
			}
		}
		if svc == nil {
			refuse("project %s has no service %q", proj.Name, o.Service)
		}
	case len(proj.Services) == 1:
		svc = &proj.Services[0]
		explain("application.service", svc.Name, "discovered", "the project's only service")
	default:
		var names []string
		for _, s := range proj.Services {
			names = append(names, s.Name)
		}
		refuse("project %s has several services (%s); choose one with -service", proj.Name, strings.Join(names, ", "))
	}
	cp := CustomerProfile{Format: CustomerProfileFormat, Activation: ActivationObserving, Revision: 1, Owner: o.Owner, Installation: o.Installation, StateDir: "state",
		Release: CustomerRelease{Dir: o.ReleaseDir, TrustPolicy: o.TrustPolicy}, Platform: PlatformProfile{Listen: o.PlatformListen},
		Gateway: CustomerGateway{Producer: "gw-1", CaptureFailurePolicy: o.CapturePolicy}}
	explain("revision", "1", "default", "the first revision of this customization; increase it with every change you make to the profile")
	if o.Owner == "" {
		refuse("-owner is required: the person or team who owns this customization")
	}
	if !contract.ValidName(o.Installation) {
		refuse("-installation must be a lowercase name (letters, digits, dashes)")
	}
	if o.ReleaseDir == "" || o.TrustPolicy == "" {
		refuse("-release and -trust-policy are required: the profile runs only a verified release")
	}
	if svc != nil {
		cp.Application.Project, cp.Application.Service = proj.Name, svc.Name
		cp.Application.ComposeFiles, cp.Application.WorkingDir = proj.ConfigFiles, proj.WorkingDir
		explain("application.compose_files", strings.Join(proj.ConfigFiles, ","), "discovered", "how the project is run today; a cutover change plan edits only these files, bound to their digests")
		if proj.WorkingDir == "" {
			refuse("the project's working directory is unknown (no com.docker.compose.project.working_dir label)")
		}
		// Adapter.
		var adapter *adapters.Adapter
		if o.Adapter != "" {
			a, err := adapters.Lookup(o.Adapter)
			if err != nil {
				refuse("%v", err)
			} else {
				adapter = a
				explain("adapter", a.Ref(), "chosen", "named with -adapter")
			}
		} else if all, err := adapters.All(); err == nil {
			for _, a := range all {
				for _, q := range a.Qualified {
					if q.Image == svc.Image {
						adapter = a
						explain("adapter", a.Ref(), "discovered", "the service runs "+svc.Image+", the image adapter "+a.Ref()+" was qualified with")
					}
				}
			}
			if adapter == nil {
				adapter, _ = adapters.Lookup("generic-http@1")
				explain("adapter", "generic-http@1", "default", "no adapter was qualified with "+svc.Image+"; the generic adapter has one catch-all route: replace target.routes, protected_routes and samples with your application's")
				d.Confirm = append(d.Confirm, "replace the generic adapter's target presets (routes, protected routes, samples) with your application's")
			}
		}
		if adapter != nil {
			cp.Adapter = adapter.Ref()
			for _, s := range adapter.ApplicationSettings {
				d.Confirm = append(d.Confirm, "application setting ("+adapter.Ref()+"): "+s)
			}
		}
		// Port.
		switch {
		case o.Port != 0:
			cp.Application.Port = o.Port
			explain("application.port", strconv.Itoa(o.Port), "chosen", "named with -port")
		case adapter != nil && adapter.ServicePort != 0:
			cp.Application.Port = adapter.ServicePort
			explain("application.port", strconv.Itoa(adapter.ServicePort), "adapter", "the port adapter "+adapter.Ref()+" serves HTTP on")
		default:
			var tcp []string
			for _, p := range svc.ExposedPorts {
				if strings.HasSuffix(p, "/tcp") {
					tcp = append(tcp, strings.TrimSuffix(p, "/tcp"))
				}
			}
			if len(tcp) == 1 {
				cp.Application.Port, _ = strconv.Atoi(tcp[0])
				explain("application.port", tcp[0], "discovered", "the service's only exposed TCP port")
			} else {
				refuse("the service exposes %v; choose its HTTP port with -port", svc.ExposedPorts)
			}
		}
		// Plaintext HTTP on the chosen port, when the port is published and
		// was probed.
		for _, pp := range svc.Published {
			for _, pr := range svc.Probes {
				if pp.ContainerPort == strconv.Itoa(cp.Application.Port) && strings.HasSuffix(pr.Address, ":"+pp.HostPort) && pr.TLS {
					refuse("port %d terminates TLS in the application; Sentry must be the first TLS terminator and HTTP parser", cp.Application.Port)
				}
			}
		}
		// Network.
		switch {
		case o.Network != "":
			cp.Application.Network = o.Network
			explain("application.network", o.Network, "chosen", "named with -network")
		case len(svc.Networks) == 1:
			cp.Application.Network = svc.Networks[0].Name
			explain("application.network", cp.Application.Network, "discovered", "the service's only network; the gateway and the restoration path join it and reach the service by name")
		default:
			refuse("the service is on %d networks; choose the one Sentry joins with -network", len(svc.Networks))
		}
	}
	// Names, ports and front door placement.
	cp.Application.Hostname, cp.Application.ClientPort = o.Hostname, o.ClientPort
	if o.Hostname == "" {
		refuse("-hostname is required: the DNS name clients use for the application")
	}
	explain("application.hostname", o.Hostname, "chosen", "the name in the certificate and in client URLs")
	cp.FrontDoor = CustomerFrontDoor{Listen: o.Listen, StagingListen: o.StagingListen, ControlListen: o.ControlListen, Subnet: o.Subnet, TrustRevision: 1, OperatorKeys: o.OperatorKeys}
	explain("front_door.listen", o.Listen, "chosen", "where clients connect after cutover (the application's published port is removed then)")
	explain("front_door.staging_listen", o.StagingListen, "chosen", "host loopback only: verifies the full path before cutover")
	explain("front_door.control_listen", o.ControlListen, "chosen", "host loopback only: status, operator restoration and audit")
	explain("front_door.subnet", o.Subnet, "chosen", "the Sentry-owned edge network; the front door is its tenth address and the gateway trusts PROXY v2 only from it")
	if _, port, err := net.SplitHostPort(o.Listen); err == nil && o.ClientPort == 0 {
		cp.Application.ClientPort, _ = strconv.Atoi(port)
		explain("application.client_port", port, "default", "the front door's client port; set -client-port when a port translation sits in front of the host")
	}
	if len(o.OperatorKeys) == 0 {
		refuse("-operator-key is required: the operator restoration public key from drostctl emergency keygen")
	}
	// TLS.
	cp.TLS = CustomerTLS{Source: o.TLSSource, CertFile: o.CertFile, KeyFile: o.KeyFile, CAFile: o.CAFile, ClientAuth: o.ClientAuth, ClientCAFile: o.ClientCAFile, MinVersion: o.MinTLS, HTTP2: o.HTTP2}
	switch o.TLSSource {
	case TLSFiles:
		explain("tls", o.CertFile, "chosen", "the operator's certificate; Sentry's gateway and the restoration path present it")
		if names, err := certNames(o.CertFile); err == nil && o.Hostname != "" && !nameCovered(names, o.Hostname) {
			refuse("certificate %s does not cover %s (it names %s)", o.CertFile, o.Hostname, strings.Join(names, ", "))
		}
	case TLSLocalCA:
		explain("tls", "local_ca", "chosen", "a local test CA issued by drostctl: evaluation only; clients must trust its CA explicitly")
		d.Confirm = append(d.Confirm, "tls.source local_ca is for evaluation; supply your certificate files for real clients")
	default:
		refuse("-tls-source files (with -tls-cert, -tls-key, -tls-ca) or local_ca (evaluation) is required")
	}
	if o.ClientAuth == "" {
		cp.TLS.ClientAuth = "none"
	}
	explain("tls.client_auth", cp.TLS.ClientAuth, map[bool]string{true: "default", false: "chosen"}[o.ClientAuth == ""], "declare require if clients present certificates today: moving client authentication to Sentry is part of the reviewed plan")
	if o.MinTLS == "" {
		cp.TLS.MinVersion = "1.2"
	}
	// Capture and storage.
	if o.CapturePolicy != contract.CaptureAvailabilityPreferred && o.CapturePolicy != contract.CaptureEvidenceRequired {
		refuse("-capture-policy availability_preferred or evidence_required must be chosen explicitly")
	}
	explain("gateway.capture_failure_policy", o.CapturePolicy, "chosen", "what the gateway does when it cannot record evidence; neither choice opens the restoration path")
	switch o.Catalog {
	case "", "bbolt":
		explain("catalog", "bbolt", map[bool]string{true: "default", false: "chosen"}[o.Catalog == ""], "embedded catalog on this host")
	case "postgresql":
		cp.Catalog = &CatalogProfile{Backend: "postgresql", PostgreSQL: &PostgreSQLProfile{Compose: true, Schema: "sentry_catalog", RuntimeRole: "sentry_runtime"}}
		explain("catalog", "postgresql (run by the installation)", "chosen", "PostgreSQL 17.11 from the pinned image in the runtime project; its volume is installation data")
	default:
		refuse("-catalog must be bbolt or postgresql")
	}
	cp.Target = CustomerTarget{ID: cp.Application.Service}
	if !contract.ValidName(cp.Target.ID) {
		cp.Target.ID = "app"
	}
	explain("target.id", cp.Target.ID, "default", "the platform target the gateway reports evidence for")
	cp.Clients = defaultCustomerClients()
	explain("clients", "install-verifier, agent", "default", "install-verifier performs drostctl install verify's harmless scoped action; agent is the standing grant for your external agent (edit its capabilities and constraints)")
	d.Confirm = append(d.Confirm, "review the agent's standing grant: its capabilities and constraints are what your agent may do without asking")
	d.Profile = cp
	if len(refusals) > 0 {
		return d, fmt.Errorf("%w:\n  %s", ErrDraftRefused, strings.Join(refusals, "\n  "))
	}
	return d, nil
}

func nameCovered(names []string, host string) bool {
	for _, n := range names {
		if strings.EqualFold(n, host) {
			return true
		}
		if strings.HasPrefix(n, "*.") && strings.Count(host, ".") >= 2 && strings.EqualFold(n[2:], host[strings.Index(host, ".")+1:]) {
			return true
		}
	}
	return false
}

// defaultCustomerClients are the drafted principals: the verifier used by
// drostctl install verify (one narrowly bounded deny capability) and an
// agent with a standing grant for the customer's external agent.
func defaultCustomerClients() []ClientProfile {
	base := contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 3, MaxActionsPerHour: 30, MaxImpactFraction: 0.3,
		OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 6}
	verifier := base
	verifier.MaxDurationSeconds, verifier.MaxConcurrentActions, verifier.MaxActionsPerHour, verifier.MaxImpactFraction = 300, 1, 6, 0.05
	return []ClientProfile{
		{Name: "install-verifier", Role: contract.RoleDefender, Grant: &GrantProfile{Capabilities: []string{"evidence.raw_read", "action.preview", "action.gateway.request_deny"}, Modes: []string{"enforce"}, Constraints: verifier}},
		{Name: "agent", Role: contract.RoleDefender, Grant: &GrantProfile{Capabilities: []string{"evidence.raw_read", "assessment.submit", "action.preview", "action.gateway.request_deny"}, Modes: []string{"simulate", "enforce"}, Constraints: base}},
	}
}
