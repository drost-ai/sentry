package localctl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

// ProfileFormatV2 is a local profile with an edge section (E02 profiles,
// docs/e02-edge-contract.md section 1).
const ProfileFormatV2 = "drost.sentry.local-profile.v2"

// Edge profile kinds.
const (
	EdgeDirectTLS = "direct-tls"
	EdgeProxyV2   = "proxy-v2"
	EdgeL7Append  = "l7-append"
)

// TLS certificate sources.
const (
	TLSLocalCA = "local_ca" // drostctl issues a local test CA and certificates (not for production)
	TLSFiles   = "files"    // operator-supplied certificate and key
)

// EdgeProfile declares how traffic reaches the gateway and how the
// gateway identifies clients, inspects bodies and recovers.
type EdgeProfile struct {
	Kind           string                         `json:"profile"`
	TLS            *EdgeTLS                       `json:"tls,omitempty"`
	Trust          EdgeTrust                      `json:"trust"`
	Proxy          *EdgeProxy                     `json:"proxy,omitempty"`
	Protocols      EdgeProtocols                  `json:"protocols"`
	BodyInspection *contract.BodyInspectionPolicy `json:"body_inspection,omitempty"`
	LiveDisabled   bool                           `json:"live_disabled,omitempty"`
	// Diagnostics.DeliveryTrace makes every gateway write its delivery
	// timing (no evidence content) to delivery-trace.jsonl in its state.
	Diagnostics *EdgeDiagnostics `json:"diagnostics,omitempty"`
	Recovery    EdgeRecovery     `json:"recovery"`
	TwoSource   *EdgeTwoSource   `json:"two_source,omitempty"`
	// ExtraGateways (native direct-tls) are further gateways for the same
	// target, each with its own producer, secrets and state; all of them
	// form the target's gateway membership.
	ExtraGateways []EdgeGateway `json:"extra_gateways,omitempty"`
}

// EdgeDiagnostics are opt-in measurement outputs.
type EdgeDiagnostics struct {
	DeliveryTrace bool `json:"delivery_trace,omitempty"`
}

// EdgeGateway is one additional gateway.
type EdgeGateway struct {
	Producer string `json:"producer"`
	Listen   string `json:"listen"`
}

// MaxExtraGateways bounds the additional gateways of a profile.
const MaxExtraGateways = 3

// extraGateways returns the profile's additional gateways.
func (p *Profile) extraGateways() []EdgeGateway {
	if e := p.edge(); e != nil {
		return e.ExtraGateways
	}
	return nil
}

// Per-gateway paths of an additional gateway.
func (l Layout) gatewaySecrets(producer string) string {
	return filepath.Join(l.Root, "secrets", "gateway-"+producer)
}
func (l Layout) gatewayState(producer string) string {
	return filepath.Join(l.Root, "gateway-"+producer+"-state")
}
func (l Layout) gatewayConfig(producer string) string {
	return filepath.Join(l.Config, "gateway-"+producer+".json")
}

// extraDirs are the directories of the additional gateways.
func (p *Profile) extraDirs() []string {
	l := p.Layout()
	var out []string
	for _, g := range p.extraGateways() {
		out = append(out, l.gatewaySecrets(g.Producer), l.gatewayState(g.Producer))
	}
	if a := p.Archive; a != nil && a.Adapter == "local" {
		out = append(out, filepath.Join(l.Root, "platform-archive"))
	}
	return out
}

// extraGatewayConfig renders an additional gateway's configuration: the
// primary's with its own producer, listener, secrets and state.
func (p *Profile) extraGatewayConfig(g EdgeGateway) map[string]any {
	cfg := p.GatewayConfig()
	cfg["producer"], cfg["state_dir"] = g.Producer, "../gateway-"+g.Producer+"-state"
	sec := "../secrets/gateway-" + g.Producer + "/"
	cfg["spool_key_file"], cfg["producer_token_file"], cfg["executor_token_file"], cfg["probe_key_file"] = sec+"spool.key", sec+"producer.token", sec+"executor.token", sec+"probe.key"
	l := cfg["listeners"].([]any)[0].(map[string]any)
	nl := map[string]any{}
	for k, v := range l {
		nl[k] = v
	}
	nl["listen"] = g.Listen
	cfg["listeners"] = []any{nl}
	return cfg
}

// EdgeTLS is the gateway's TLS termination.
type EdgeTLS struct {
	Source       string `json:"source"`
	CertFile     string `json:"cert_file,omitempty"`
	KeyFile      string `json:"key_file,omitempty"`
	ClientAuth   string `json:"client_auth,omitempty"`
	ClientCAFile string `json:"client_ca_file,omitempty"`
	MinVersion   string `json:"min_version,omitempty"`
}

// EdgeTrust is the client-identity trust rule: the PROXY v2 senders or the
// L7 proxies trusted to assert the client (none for direct-tls).
type EdgeTrust struct {
	RuleID   string   `json:"rule_id"`
	Revision int      `json:"revision"`
	Senders  []string `json:"trusted_senders,omitempty"`
}

// EdgeProxy is the local proxy fixture (a simulation) clients connect to in
// the proxy-v2 and l7-append profiles.
type EdgeProxy struct {
	Listen string `json:"listen"`
}

// EdgeProtocols is the protocol posture. HTTP/3 and h2c are unavailable in
// E02; asking for them is an error, not a downgrade.
type EdgeProtocols struct {
	HTTP2          bool   `json:"http2"`
	HTTP3          bool   `json:"http3"`
	H2C            bool   `json:"h2c"`
	UpstreamAltSvc string `json:"upstream_alt_svc"`
}

// EdgeRecovery declares the operator recovery path.
type EdgeRecovery struct {
	// EmergencyKey issues the platform's emergency activation key, so an
	// operator can authorize a pre-staged restoration path.
	EmergencyKey bool `json:"emergency_key"`
}

// EdgeTwoSource places two client containers at fixed addresses on the
// Compose network (compose mode only).
type EdgeTwoSource struct {
	Subnet  string `json:"subnet"`
	ClientA string `json:"client_a"`
	ClientB string `json:"client_b"`
}

// edge returns the profile's edge section, or nil for a v1 profile.
func (p *Profile) edge() *EdgeProfile {
	if p.Format != ProfileFormatV2 && p.Customer == nil {
		return nil
	}
	return p.Edge
}

func ipv4Listen(name, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() && !a.Is4In6() {
		return fmt.Errorf("%s: IPv6 is not qualified end to end in E02; use an IPv4 loopback address", name)
	}
	return nil
}

// validateEdge checks the edge section; each error names the supported
// alternative.
func (p *Profile) validateEdge() []error {
	e := p.Edge
	if e == nil {
		return []error{errors.New("a v2 profile needs an edge section (profile direct-tls, proxy-v2 or l7-append)")}
	}
	var errs []error
	switch e.Kind {
	case EdgeDirectTLS, EdgeProxyV2, EdgeL7Append:
	default:
		errs = append(errs, fmt.Errorf("edge.profile %q is not supported; use direct-tls, proxy-v2 or l7-append", e.Kind))
	}
	if e.Protocols.HTTP3 {
		errs = append(errs, errors.New("edge.protocols.http3: HTTP/3 is unavailable in E02 (capture.http3); set it to false"))
	}
	if e.Protocols.H2C {
		errs = append(errs, errors.New("edge.protocols.h2c: cleartext HTTP/2 is unavailable (capture.h2c); use http2 over TLS"))
	}
	switch e.Protocols.UpstreamAltSvc {
	case "strip", "pass":
	default:
		errs = append(errs, errors.New("edge.protocols.upstream_alt_svc must be strip (remove an upstream Alt-Svc so it cannot advertise a path around the gateway) or pass"))
	}
	if e.Protocols.HTTP2 && e.TLS == nil {
		errs = append(errs, errors.New("edge.protocols.http2 needs edge.tls: HTTP/2 is offered over TLS only"))
	}
	if e.Kind == EdgeDirectTLS && e.TLS == nil {
		errs = append(errs, errors.New("the direct-tls profile needs edge.tls (source local_ca, or files with cert_file and key_file)"))
	}
	if t := e.TLS; t != nil {
		switch t.Source {
		case TLSLocalCA:
			if t.CertFile != "" || t.KeyFile != "" || t.ClientCAFile != "" {
				errs = append(errs, errors.New("edge.tls: local_ca issues its own certificates; remove cert_file, key_file and client_ca_file or use source files"))
			}
		case TLSFiles:
			for name, f := range map[string]string{"cert_file": t.CertFile, "key_file": t.KeyFile} {
				if f == "" {
					errs = append(errs, fmt.Errorf("edge.tls.%s is required with source files", name))
				} else if _, err := os.Stat(p.Resolve(f)); err != nil {
					errs = append(errs, fmt.Errorf("edge.tls.%s: %v (supply the operator's certificate files, or use source local_ca for a local test CA)", name, err))
				}
			}
			if t.ClientAuth == "require" && t.ClientCAFile == "" {
				errs = append(errs, errors.New("edge.tls.client_auth require needs client_ca_file with source files"))
			}
		default:
			errs = append(errs, errors.New("edge.tls.source must be local_ca or files"))
		}
		switch t.ClientAuth {
		case "", "none", "request", "require":
		default:
			errs = append(errs, errors.New("edge.tls.client_auth must be none, request or require"))
		}
		switch t.MinVersion {
		case "", "1.2", "1.3":
		default:
			errs = append(errs, errors.New("edge.tls.min_version must be 1.2 or 1.3"))
		}
	}
	if !contract.ValidName(e.Trust.RuleID) || e.Trust.Revision < 1 {
		errs = append(errs, errors.New("edge.trust needs rule_id (name grammar) and revision of at least 1"))
	}
	switch e.Kind {
	case EdgeDirectTLS:
		if len(e.Trust.Senders) > 0 || e.Proxy != nil {
			errs = append(errs, errors.New("direct-tls trusts no sender or proxy; remove edge.trust.trusted_senders and edge.proxy"))
		}
	case EdgeProxyV2, EdgeL7Append:
		if len(e.Trust.Senders) == 0 {
			errs = append(errs, fmt.Errorf("%s needs edge.trust.trusted_senders: the CIDR prefixes of the proxies allowed to assert clients", e.Kind))
		}
		for _, s := range e.Trust.Senders {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				errs = append(errs, fmt.Errorf("edge.trust.trusted_senders: %q is not a CIDR prefix", s))
			} else if !pfx.Addr().Is4() {
				errs = append(errs, fmt.Errorf("edge.trust.trusted_senders: %q is IPv6, which is not qualified in E02", s))
			}
		}
		if e.Proxy == nil {
			errs = append(errs, fmt.Errorf("%s needs edge.proxy.listen for the local proxy fixture clients connect to", e.Kind))
		} else if err := loopbackListen("edge.proxy.listen", e.Proxy.Listen); err != nil {
			errs = append(errs, err)
		}
		if p.Mode == ModeCompose {
			errs = append(errs, fmt.Errorf("%s is supported in native mode; the Compose profile qualifies direct-tls with two client containers", e.Kind))
		}
	}
	if b := e.BodyInspection; b != nil && (b.MaxInspectBytes < 1 || b.MaxInspectBytes > contract.CeilingMaxInspectBytes) {
		errs = append(errs, fmt.Errorf("edge.body_inspection.max_inspect_bytes must be within 1-%d", contract.CeilingMaxInspectBytes))
	}
	if ts := e.TwoSource; ts != nil {
		if p.Mode != ModeCompose {
			errs = append(errs, errors.New("edge.two_source needs compose mode: on this host use the native two-address test, in Compose two client containers"))
		}
		subnet, err := netip.ParsePrefix(ts.Subnet)
		if err != nil || !subnet.Addr().Is4() || !subnet.Addr().IsPrivate() || subnet.Bits() < 16 || subnet.Bits() > 28 {
			errs = append(errs, errors.New("edge.two_source.subnet must be a private IPv4 prefix /16-/28 not used by another Docker network"))
		} else {
			for name, a := range map[string]string{"client_a": ts.ClientA, "client_b": ts.ClientB} {
				addr, err := netip.ParseAddr(a)
				if err != nil || !subnet.Contains(addr) || addr == subnet.Addr() {
					errs = append(errs, fmt.Errorf("edge.two_source.%s must be a host address inside %s", name, ts.Subnet))
				}
			}
			if ts.ClientA == ts.ClientB {
				errs = append(errs, errors.New("edge.two_source clients need two different addresses"))
			}
		}
	}
	for name, addr := range map[string]string{"platform.listen": p.Platform.Listen, "gateway.listen": p.Gateway.Listen} {
		if err := ipv4Listen(name, addr); err != nil {
			errs = append(errs, err)
		}
	}
	if len(e.ExtraGateways) > 0 {
		if e.Kind != EdgeDirectTLS || p.Mode != ModeNative {
			errs = append(errs, errors.New("edge.extra_gateways are supported with the native direct-tls profile"))
		}
		if len(e.ExtraGateways) > MaxExtraGateways {
			errs = append(errs, fmt.Errorf("at most %d extra gateways", MaxExtraGateways))
		}
		producers := map[string]bool{p.Gateway.Producer: true}
		listens := map[string]bool{p.Platform.Listen: true, p.Gateway.Listen: true, p.Fixture.Listen: true, p.Fixture.IntrospectionListen: true}
		for i, g := range e.ExtraGateways {
			if !contract.ValidName(g.Producer) || producers[g.Producer] {
				errs = append(errs, fmt.Errorf("edge.extra_gateways[%d].producer %q is invalid or not unique", i, g.Producer))
			}
			producers[g.Producer] = true
			if err := loopbackListen(fmt.Sprintf("edge.extra_gateways[%d].listen", i), g.Listen); err != nil {
				errs = append(errs, err)
			} else if listens[g.Listen] {
				errs = append(errs, fmt.Errorf("edge.extra_gateways[%d].listen %s is already used", i, g.Listen))
			}
			listens[g.Listen] = true
		}
	}
	return errs
}

// Edge state paths.
func (l Layout) edgeTLSDir() string     { return filepath.Join(l.SecretsGateway, "tls") }
func (l Layout) edgeCA() string         { return filepath.Join(l.SecretsClients, "edge-ca.pem") }
func (l Layout) edgeCAKey() string      { return filepath.Join(l.Root, "secrets", "ca", "edge-ca.key") }
func (l Layout) edgeClientCert() string { return filepath.Join(l.SecretsClients, "edge-client.crt") }
func (l Layout) edgeClientKey() string  { return filepath.Join(l.SecretsClients, "edge-client.key") }
func (l Layout) originToken() string    { return filepath.Join(l.SecretsGateway, "origin-auth.token") }
func (l Layout) proxyToken() string {
	return filepath.Join(l.Root, "secrets", "proxy", "origin-auth.token")
}
func (l Layout) probeCA() string { return filepath.Join(l.SecretsPlatform, "edge-ca.pem") }

// certPaths are the gateway certificate, key and client CA files as the
// host sees them ("" when not used).
func (p *Profile) certPaths() (cert, key, clientCA string) {
	e, l := p.edge(), p.Layout()
	if e == nil || e.TLS == nil {
		return "", "", ""
	}
	if e.TLS.Source == TLSFiles {
		cert, key = p.Resolve(e.TLS.CertFile), p.Resolve(e.TLS.KeyFile)
		if e.TLS.ClientCAFile != "" {
			clientCA = p.Resolve(e.TLS.ClientCAFile)
		}
		return
	}
	cert, key = filepath.Join(l.edgeTLSDir(), "server.crt"), filepath.Join(l.edgeTLSDir(), "server.key")
	if auth := e.TLS.ClientAuth; auth == "request" || auth == "require" {
		clientCA = l.edgeCA()
	}
	return
}

// configRel is path relative to the config directory (as the gateway and
// platform read it), or its container path in compose mode.
func (p *Profile) configRel(path string) string {
	l := p.Layout()
	if p.Mode == ModeCompose {
		if rel, err := filepath.Rel(l.Root, path); err == nil && !strings.HasPrefix(rel, "..") {
			return "/state/" + filepath.ToSlash(rel)
		}
	}
	rel, err := filepath.Rel(l.Config, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(rel)
}

// gatewayConfigV2 renders gateway-config v2 for the edge profile.
func (p *Profile) gatewayConfigV2(cfg map[string]any, a Addresses) map[string]any {
	e := p.edge()
	cfg["format"] = "drost.sentry.gateway-config.v2"
	delete(cfg, "listen")
	listener := map[string]any{"listen": a.GatewayListen}
	switch e.Kind {
	case EdgeDirectTLS:
		listener["id"], listener["kind"] = "edge", contract.ListenerDirect
	case EdgeProxyV2:
		listener["id"], listener["kind"], listener["allowed_senders"] = "edge-proxy", contract.ListenerProxyV2, e.Trust.Senders
	case EdgeL7Append:
		listener["id"], listener["kind"], listener["trusted_proxies"] = "edge-l7", contract.ListenerL7Trusted, e.Trust.Senders
		listener["origin_auth_token_file"] = p.configRel(p.Layout().originToken())
	}
	if e.TLS != nil {
		cert, key, clientCA := p.certPaths()
		t := map[string]any{"cert_file": p.configRel(cert), "key_file": p.configRel(key), "reload_check_ms": 1000}
		if e.TLS.Source == TLSFiles && p.Mode == ModeCompose {
			t["cert_file"], t["key_file"] = "/state/edge-tls/server.crt", "/state/edge-tls/server.key"
		}
		if e.TLS.ClientAuth != "" {
			t["client_auth"] = e.TLS.ClientAuth
		}
		if clientCA != "" {
			t["client_ca_file"] = p.configRel(clientCA)
		}
		if e.TLS.MinVersion != "" {
			t["min_version"] = e.TLS.MinVersion
		}
		http2 := e.Protocols.HTTP2
		t["http2"] = http2
		listener["tls"] = t
	}
	cfg["listeners"] = []any{listener}
	cfg["trust"] = map[string]any{"rule_id": e.Trust.RuleID, "revision": e.Trust.Revision}
	cfg["upstream_alt_svc"] = e.Protocols.UpstreamAltSvc
	if e.LiveDisabled {
		cfg["live"] = map[string]any{"disabled": true}
	}
	if e.Diagnostics != nil && e.Diagnostics.DeliveryTrace {
		cfg["diagnostics"] = map[string]any{"delivery_trace": true}
	}
	return cfg
}

// targetEdge adds the v2 target configuration: the trust rule and body
// inspection bounds.
func (p *Profile) targetEdge(cfg *contract.TargetConfig) {
	e := p.edge()
	if e == nil {
		return
	}
	cfg.Format = contract.FormatTargetConfigV2
	trust := contract.TrustPolicy{RuleID: e.Trust.RuleID, Revision: e.Trust.Revision, Profile: contract.TrustDirect}
	switch e.Kind {
	case EdgeProxyV2:
		trust.Profile, trust.TrustedSenders = contract.TrustProxyV2, e.Trust.Senders
	case EdgeL7Append:
		trust.Profile, trust.TrustedSenders = contract.TrustL7Append, e.Trust.Senders
	}
	cfg.ClientIdentity = &trust
	cfg.BodyInspection = e.BodyInspection
}

// EdgePlan is the reviewable edge posture of a v2 profile.
type EdgePlan struct {
	Profile        string            `json:"profile"`
	ClientsConnect string            `json:"clients_connect_to"`
	TLS            map[string]string `json:"tls"`
	Trust          map[string]any    `json:"trust"`
	Protocols      map[string]string `json:"protocols"`
	CaptureFailure string            `json:"capture_failure_policy"`
	Inspection     map[string]any    `json:"body_inspection"`
	Live           string            `json:"live_publication"`
	Recovery       []string          `json:"recovery"`
	Bypass         string            `json:"bypass"`
	TwoSource      map[string]string `json:"two_source,omitempty"`
	Gateways       []string          `json:"gateways,omitempty"`
}

// edgePlan summarizes the edge posture and returns the digests of the
// operator-supplied or generated TLS files it binds.
func (p *Profile) edgePlan() (*EdgePlan, map[string]string) {
	e := p.edge()
	a := p.Addresses()
	ep := &EdgePlan{Profile: e.Kind, ClientsConnect: a.HostGatewayURL, CaptureFailure: p.Gateway.CaptureFailurePolicy,
		TLS: map[string]string{"terminates": "none: plaintext HTTP/1.1 on loopback"}, Inspection: map[string]any{}}
	artifacts := map[string]string{}
	if e.TLS != nil {
		cert, key, clientCA := p.certPaths()
		ep.TLS = map[string]string{"terminates": "at the gateway listener", "source": e.TLS.Source, "certificate": cert, "client_auth": orDefault(e.TLS.ClientAuth, "none"), "min_version": orDefault(e.TLS.MinVersion, "1.2")}
		if e.TLS.Source == TLSLocalCA {
			ep.TLS["note"] = "drostctl issues a local test CA (not for production); clients trust " + p.Layout().edgeCA()
		}
		for name, f := range map[string]string{"tls_certificate": cert, "tls_key": key, "tls_client_ca": clientCA} {
			if f == "" {
				continue
			}
			if d, err := fileDigest(f); err == nil {
				artifacts[name] = d
				if name == "tls_certificate" {
					ep.TLS["certificate_sha256"] = d
				}
			} else {
				artifacts[name] = "generated at apply"
			}
		}
	}
	ep.Trust = map[string]any{"rule_id": e.Trust.RuleID, "revision": e.Trust.Revision}
	switch e.Kind {
	case EdgeDirectTLS:
		ep.Trust["client_identity"] = "the TCP peer of the gateway listener"
	case EdgeProxyV2:
		ep.Trust["client_identity"] = "the PROXY v2 source asserted by an allowed sender"
		ep.Trust["trusted_senders"] = e.Trust.Senders
		ep.ClientsConnect = "http://" + e.Proxy.Listen + " (PROXY v2 sender fixture, a simulation)"
	case EdgeL7Append:
		ep.Trust["client_identity"] = "the rightmost element of one X-Forwarded-For line from a trusted proxy presenting the origin token"
		ep.Trust["trusted_proxies"] = e.Trust.Senders
		ep.ClientsConnect = "http://" + e.Proxy.Listen + " (L7 proxy fixture, a simulation)"
	}
	h2 := "not offered (no TLS)"
	if e.TLS != nil {
		h2 = "not offered"
		if e.Protocols.HTTP2 {
			h2 = "offered over TLS (ALPN h2)"
		}
	}
	ep.Protocols = map[string]string{"http1.1": "offered", "http2": h2, "h2c": "unavailable; upgrade offers are removed", "http3": "unavailable; not advertised",
		"upstream_alt_svc": e.Protocols.UpstreamAltSvc, "connect": "refused (405)"}
	if b := e.BodyInspection; b != nil {
		ep.Inspection = map[string]any{"max_inspect_bytes": b.MaxInspectBytes, "allow_indeterminate_pass": b.AllowIndeterminatePass, "allow_body_probes": b.AllowBodyProbes,
			"max_body_previews_per_hour": b.MaxBodyPreviewsPerHour, "mode": contract.InspectModePreForward, "matcher": contract.BodyMatcherVersion}
	} else {
		ep.Inspection["state"] = "no body_inspection: body clauses cannot be installed on this target"
	}
	ep.Live = "enabled: open transactions publish segments"
	if e.LiveDisabled {
		ep.Live = "disabled: one record per transaction"
	}
	ep.Recovery = []string{"stop-new-actions, revoke-controls, restore-policy-set: drostctl local recover"}
	if e.Recovery.EmergencyKey {
		ep.Recovery = append(ep.Recovery, "emergency restoration: the platform holds an emergency activation key; placing it at the operator's pre-staged path is the operator's step (check with drostctl local restoration -op preflight); coverage is restored only by the path's closure receipt (docs/gateway-policies.md)")
	} else {
		ep.Recovery = append(ep.Recovery, "emergency restoration: not configured (no emergency key)")
	}
	ep.Bypass = "native: the fixture origin listens on host loopback and is reachable around the gateway (development fixture)"
	if p.Mode == ModeCompose {
		ep.Bypass = "compose: the fixture origin is not published to the host; only the gateway, platform and fixture introspection are"
	}
	if ts := e.TwoSource; ts != nil {
		ep.TwoSource = map[string]string{"subnet": ts.Subnet, "client_a": ts.ClientA, "client_b": ts.ClientB}
	}
	if len(e.ExtraGateways) > 0 {
		names := []string{p.Gateway.Producer + " " + p.Gateway.Listen}
		for _, g := range e.ExtraGateways {
			names = append(names, g.Producer+" "+g.Listen)
		}
		ep.Gateways = names
		ep.Recovery = append(ep.Recovery, "gateway membership: every listed gateway; a control is applied and verified only through all of them")
	}
	return ep, artifacts
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// applyEdge creates the edge secrets that do not exist yet: the local test
// CA and certificates, the L7 origin token and the emergency key.
func (p *Profile) applyEdge(created func(kind, path string)) error {
	e, l := p.edge(), p.Layout()
	if e == nil {
		return nil
	}
	if e.TLS != nil && e.TLS.Source == TLSLocalCA {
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
		cert, key, _ := p.certPaths()
		if _, err := os.Stat(cert); errors.Is(err, os.ErrNotExist) {
			if err := issueLeaf(ca, caKey, cert, key, true); err != nil {
				return err
			}
			created("tls", cert)
		}
		if auth := e.TLS.ClientAuth; auth == "request" || auth == "require" {
			if _, err := os.Stat(l.edgeClientCert()); errors.Is(err, os.ErrNotExist) {
				if err := issueLeaf(ca, caKey, l.edgeClientCert(), l.edgeClientKey(), false); err != nil {
					return err
				}
				created("tls", l.edgeClientCert())
			}
		}
	}
	if e.TLS != nil {
		// The platform's verification prober trusts the gateway's CA.
		src := l.edgeCA()
		if e.TLS.Source == TLSFiles {
			src = ""
			if e.TLS.ClientCAFile != "" {
				src = p.Resolve(e.TLS.ClientCAFile)
			}
		}
		if src != "" {
			data, err := os.ReadFile(src)
			if err != nil {
				return err
			}
			if have, err := os.ReadFile(l.probeCA()); err != nil || string(have) != string(data) {
				if err := writeFile(l.probeCA(), data, 0o600, true); err != nil {
					return err
				}
				created("ca", l.probeCA())
			}
		}
	}
	if e.Kind == EdgeL7Append {
		if _, err := os.Stat(l.originToken()); errors.Is(err, os.ErrNotExist) {
			var b [32]byte
			rand.Read(b[:])
			token := hex.EncodeToString(b[:]) + "\n"
			if err := os.MkdirAll(filepath.Dir(l.proxyToken()), 0o700); err != nil {
				return err
			}
			for _, path := range []string{l.originToken(), l.proxyToken()} {
				if err := writeFile(path, []byte(token), 0o600, false); err != nil {
					return err
				}
				created("credential", path)
			}
		}
	}
	return nil
}

func loadOrIssueCA(l Layout, created func(kind, path string)) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	if certPEM, err := os.ReadFile(l.edgeCA()); err == nil {
		keyPEM, err := os.ReadFile(l.edgeCAKey())
		if err != nil {
			return nil, nil, fmt.Errorf("edge CA certificate exists without its key %s; remove both to reissue: %w", l.edgeCAKey(), err)
		}
		cb, _ := pem.Decode(certPEM)
		kb, _ := pem.Decode(keyPEM)
		if cb == nil || kb == nil {
			return nil, nil, errors.New("edge CA files are not PEM")
		}
		ca, err := x509.ParseCertificate(cb.Bytes)
		if err != nil {
			return nil, nil, err
		}
		key, err := x509.ParseECPrivateKey(kb.Bytes)
		return ca, key, err
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "drostctl local test CA (not for production)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	if err := writeFile(l.edgeCAKey(), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600, false); err != nil {
		return nil, nil, err
	}
	created("ca-key", l.edgeCAKey())
	if err := writeFile(l.edgeCA(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600, false); err != nil {
		return nil, nil, err
	}
	created("ca", l.edgeCA())
	ca, err := x509.ParseCertificate(der)
	return ca, key, err
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n
}

// issueLeaf issues a server certificate (for localhost, 127.0.0.1 and the
// Compose service name gateway) or a client certificate.
func issueLeaf(ca *x509.Certificate, caKey *ecdsa.PrivateKey, certPath, keyPath string, server bool) error {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: serial(), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	if server {
		tmpl.Subject = pkix.Name{CommonName: "drostctl local gateway"}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost", "gateway"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.Subject = pkix.Name{CommonName: "drostctl verify client"}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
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

// reconcileMembership makes the target's gateway membership name every
// gateway of the profile, each with its own probe URL.
func (p *Profile) reconcileMembership(ctx context.Context, admin *apiclient.Client, owned *Owned, out io.Writer) error {
	var current contract.GatewayMembership
	if err := admin.Do(ctx, "GET", "/v1/admin/targets/"+p.Target.ID+"/gateways", nil, &current); err != nil {
		return err
	}
	scheme := "http://"
	if p.edge().TLS != nil {
		scheme = "https://"
	}
	want := contract.GatewayMembership{Format: contract.FormatGatewayMembership, Target: p.Target.ID, Generation: current.Generation,
		Gateways: []contract.GatewayMember{{Name: p.Gateway.Producer, Executor: owned.Principals[p.Gateway.Producer+"-executor"], ProbeBaseURL: scheme + p.Gateway.Listen}}}
	for _, g := range p.extraGateways() {
		want.Gateways = append(want.Gateways, contract.GatewayMember{Name: g.Producer, Executor: owned.Principals[g.Producer+"-executor"], ProbeBaseURL: scheme + g.Listen})
	}
	same := len(current.Gateways) == len(want.Gateways)
	for i := 0; same && i < len(want.Gateways); i++ {
		same = current.Gateways[i] == want.Gateways[i]
	}
	if same {
		return nil
	}
	var stored contract.GatewayMembership
	if err := admin.Do(ctx, "PUT", "/v1/admin/targets/"+p.Target.ID+"/gateways", want, &stored); err != nil {
		return fmt.Errorf("gateway membership: %w", err)
	}
	fmt.Fprintf(out, "  gateway membership of %s at generation %d (%d gateways)\n", p.Target.ID, stored.Generation, len(stored.Gateways))
	return nil
}

// subnetPreflight refuses a two-source subnet that overlaps a Docker
// network other than this profile's own, before anything starts.
func (p *Profile) subnetPreflight() error {
	e := p.edge()
	if e == nil || e.TwoSource == nil {
		return nil
	}
	want := netip.MustParsePrefix(e.TwoSource.Subnet)
	out, err := exec.Command("docker", "network", "ls", "--format", "{{.Name}}").Output()
	if err != nil {
		return fmt.Errorf("listing Docker networks: %w", err)
	}
	own := p.composeProject() + "_" + composeNetwork
	for _, name := range strings.Fields(string(out)) {
		if name == own {
			continue
		}
		cfg, err := exec.Command("docker", "network", "inspect", "-f", "{{range .IPAM.Config}}{{.Subnet}} {{end}}", name).Output()
		if err != nil {
			continue
		}
		for _, s := range strings.Fields(string(cfg)) {
			if other, err := netip.ParsePrefix(s); err == nil && other.Overlaps(want) {
				return fmt.Errorf("edge.two_source.subnet %s overlaps Docker network %s (%s); choose another private /24 in the profile; nothing was started", want, name, other)
			}
		}
	}
	return nil
}

// edgeProcesses are the native processes an edge profile adds: additional
// gateways and the proxy fixture.
func (p *Profile) edgeProcesses() []PlannedProcess {
	e := p.edge()
	if e == nil || p.Mode != ModeNative {
		return nil
	}
	var out []PlannedProcess
	for _, g := range e.ExtraGateways {
		out = append(out, PlannedProcess{Name: "gateway-" + g.Producer, Binary: filepath.Join(p.Bins(), "sentry-gateway"),
			Args: []string{"serve", "-config", p.Layout().gatewayConfig(g.Producer)}, Listen: []string{g.Listen}})
	}
	if len(out) > 0 {
		return out
	}
	bin := filepath.Join(p.Bins(), "sentry-fixture")
	switch e.Kind {
	case EdgeProxyV2:
		return []PlannedProcess{{Name: "proxy", Binary: bin, Args: []string{"proxy-v2-sender", "-listen", e.Proxy.Listen, "-to", p.Gateway.Listen}, Listen: []string{e.Proxy.Listen}}}
	case EdgeL7Append:
		return []PlannedProcess{{Name: "proxy", Binary: bin, Args: []string{"l7-proxy", "-listen", e.Proxy.Listen, "-to", "http://" + p.Gateway.Listen, "-origin-token-file", p.Layout().proxyToken()}, Listen: []string{e.Proxy.Listen}}}
	}
	return nil
}

// edgeClient returns an HTTP client for the gateway (trusting the edge CA
// and presenting the verify client certificate when there is one).
func (p *Profile) edgeClient(withClientCert bool) (*http.Client, error) {
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	e, l := p.edge(), p.Layout()
	if e != nil && e.TLS != nil {
		pool := x509.NewCertPool()
		caFile := l.edgeCA()
		if e.TLS.Source == TLSFiles {
			caFile = p.Resolve(e.TLS.ClientCAFile)
		}
		if data, err := os.ReadFile(caFile); err == nil {
			pool.AppendCertsFromPEM(data)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
		tr.ForceAttemptHTTP2 = e.Protocols.HTTP2
		if withClientCert {
			pair, err := tls.LoadX509KeyPair(l.edgeClientCert(), l.edgeClientKey())
			if err != nil {
				return nil, err
			}
			tr.TLSClientConfig.Certificates = []tls.Certificate{pair}
		}
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}, nil
}

// verifyEdge checks the edge properties of a running v2 installation: the
// TLS posture, the protocol posture (no Alt-Svc, HTTP/3 not advertised), the
// client identity the platform recorded for a request sent the way the
// profile declares, and, in compose mode, two client containers recorded as
// two distinct sources.
func (p *Profile) verifyEdge(rep *VerifyReport, reader *apiclient.Client, out io.Writer) {
	e := p.edge()
	a := p.Addresses()
	start := time.Now()
	clientURL := a.HostGatewayURL
	if e.Proxy != nil {
		clientURL = "http://" + e.Proxy.Listen
	}
	needCert := e.TLS != nil && e.TLS.ClientAuth == "require"
	c, err := p.edgeClient(needCert)
	if err != nil {
		rep.Checks["edge_client"] = false
		rep.Details["edge_client"] = err.Error()
		return
	}
	marker := fmt.Sprintf("drostctl-edge-%d", time.Now().UnixNano())
	// Only observations of this check count: a recorded identity must be
	// the one the current trust rule revision produced.
	since := time.Now().UTC().Add(-2 * time.Second)
	req, _ := http.NewRequest("GET", clientURL+"/api/search?q=drostctl-edge", nil)
	req.Header.Set("X-Fixture-Marker", marker)
	resp, err := c.Do(req)
	rep.Checks["edge_request_forwarded"] = err == nil && resp.StatusCode == 200
	if err != nil {
		rep.Details["edge_request"] = err.Error()
	} else {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		rep.Details["edge_protocol"] = resp.Proto
		rep.Checks["no_alt_svc_advertised"] = resp.Header.Get("Alt-Svc") == ""
		if e.TLS != nil && resp.TLS != nil {
			rep.Details["tls_version"] = tls.VersionName(resp.TLS.Version)
			rep.Details["tls_alpn"] = resp.TLS.NegotiatedProtocol
			rep.Checks["tls_terminated_by_gateway"] = true
			if e.Protocols.HTTP2 && e.Proxy == nil {
				rep.Checks["http2_negotiated"] = resp.TLS.NegotiatedProtocol == "h2"
			}
		}
	}
	if needCert {
		bare, _ := p.edgeClient(false)
		r2, err := bare.Get(clientURL + "/api/search?q=no-client-cert")
		rep.Checks["client_certificate_required"] = err != nil || r2.StatusCode >= 400
		if err == nil {
			r2.Body.Close()
		}
	}
	if e.Proxy != nil {
		// The path around the proxy is closed (EC-14 EL-02): a request sent
		// to the gateway listener itself is refused (no PROXY header from an
		// allowed sender, or no authenticated L7 proxy) and never reaches
		// the application.
		bypass := fmt.Sprintf("drostctl-bypass-%d", time.Now().UnixNano())
		req, _ := http.NewRequest("GET", a.HostGatewayURL+"/api/search?q=drostctl-bypass", nil)
		req.Header.Set("X-Fixture-Marker", bypass)
		resp, err := c.Do(req)
		refused := err != nil
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			refused = resp.StatusCode == http.StatusForbidden && resp.Header.Get("Sentry-Decision") == "origin_not_admitted"
			rep.Details["direct_origin_status"] = fmt.Sprint(resp.StatusCode)
		}
		n, rerr := fixtureReceived(a, bypass)
		rep.Checks["direct_origin_refused"] = refused && rerr == nil && n == 0
	}
	want := map[string]string{EdgeDirectTLS: contract.MethodDirect, EdgeProxyV2: contract.MethodProxyProtocolV2, EdgeL7Append: contract.MethodTrustedL7Header}[e.Kind]
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && !rep.Checks["client_identity_recorded"] {
		var page contract.ObservationPage
		if err := reader.Do(context.Background(), "POST", "/v1/observations/query", contract.ObservationQuery{Target: p.Target.ID, Since: &since, Limit: 200}, &page); err == nil {
			for _, o := range page.Observations {
				if o.HTTP == nil || o.Source == nil {
					continue
				}
				if o.Source.Resolution == want && o.Source.TrustRule == e.Trust.RuleID && o.Source.TrustRevision == e.Trust.Revision {
					rep.Checks["client_identity_recorded"] = true
					rep.Details["client_identity"] = o.Source.Key + " via " + o.Source.Resolution + " under " + o.Source.TrustRule
				}
			}
		}
		if !rep.Checks["client_identity_recorded"] {
			time.Sleep(200 * time.Millisecond)
		}
	}
	for _, g := range e.ExtraGateways {
		// Each additional gateway serves and terminates TLS on its own
		// listener.
		resp, err := c.Get("https://" + g.Listen + "/api/search?q=drostctl-" + g.Producer)
		rep.Checks["gateway_"+g.Producer+"_forwarded"] = err == nil && resp.StatusCode == 200
		if err == nil {
			resp.Body.Close()
		}
	}
	if e.TwoSource != nil && p.Mode == ModeCompose {
		p.verifyTwoSource(rep, reader, out)
	}
	rep.Details["edge_verify_elapsed"] = time.Since(start).Round(time.Millisecond).String()
}

// verifyTwoSource runs the two client containers and checks the platform
// recorded them as two resolved sources at their declared addresses.
func (p *Profile) verifyTwoSource(rep *VerifyReport, reader *apiclient.Client, out io.Writer) {
	ts := p.edge().TwoSource
	marker := fmt.Sprintf("two-source-%d", time.Now().UnixNano())
	since := time.Now().UTC().Add(-time.Minute)
	for _, name := range []string{"client-a", "client-b"} {
		if err := composeRun(p, out, "run", "--rm", "--no-deps", name, "/sentry/sentry-fixture", "client", "-url", "https://gateway:18443/api/search?q=two-source",
			"-ca", "/state/ca.pem", "-marker", marker+"-"+name, "-count", "2"); err != nil {
			rep.Checks["two_source_clients_ran"] = false
			rep.Details["two_source"] = err.Error()
			return
		}
	}
	rep.Checks["two_source_clients_ran"] = true
	wantKeys := map[string]bool{"peer:" + ts.ClientA: false, "peer:" + ts.ClientB: false}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var page contract.ObservationPage
		if err := reader.Do(context.Background(), "POST", "/v1/observations/query", contract.ObservationQuery{Target: p.Target.ID, Since: &since, Limit: 200}, &page); err == nil {
			for _, o := range page.Observations {
				if o.Source != nil && o.Source.Resolution == contract.MethodDirect {
					if _, ok := wantKeys[o.Source.Key]; ok {
						wantKeys[o.Source.Key] = true
					}
				}
			}
		}
		if wantKeys["peer:"+ts.ClientA] && wantKeys["peer:"+ts.ClientB] {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	rep.Checks["two_sources_distinct"] = wantKeys["peer:"+ts.ClientA] && wantKeys["peer:"+ts.ClientB]
	rep.Details["two_source"] = fmt.Sprintf("client-a %s seen=%v, client-b %s seen=%v", ts.ClientA, wantKeys["peer:"+ts.ClientA], ts.ClientB, wantKeys["peer:"+ts.ClientB])
}
