// Package mcpbridge is the MCP stdio bridge of the customer preview (E04
// CP-10): a Model Context Protocol server, run by the agent's own MCP
// client as a subprocess, that maps tools one to one onto Sentry's public
// HTTP API with one configured machine principal.
//
// The bridge adds no authority. Every call carries the configured
// principal's token to the platform, which enforces role, grant, scope,
// limits, raw-read permission, idempotency and restore history exactly as
// for any HTTP client. The model cannot pick another credential, change the
// platform URL or reach anything but those API operations: there is no
// shell, URL fetch, file, database, admin, deployment or retention tool.
// Tools the principal's role and grants do not allow are not advertised.
package mcpbridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/version"
)

// ConfigFormat identifies a bridge configuration.
const ConfigFormat = "drost.sentry.mcp-bridge-config.v1"

// Defaults and ceilings.
const (
	defaultResults = 100
	defaultWait    = 20
	defaultRaw     = 256 << 10
	ceilingRaw     = 4 << 20
)

// Config is written by drostctl agent config. It holds references and
// nonsecret metadata only: the token stays in its owner-only file.
type Config struct {
	Format         string `json:"format"`
	PlatformURL    string `json:"platform_url"`
	TokenFile      string `json:"token_file"`
	Principal      string `json:"principal"`
	Target         string `json:"target"`
	MaxResults     int    `json:"max_results,omitempty"`
	MaxWaitSeconds int    `json:"max_wait_seconds,omitempty"`
	MaxRawBytes    int64  `json:"max_raw_bytes,omitempty"`
}

// LoadConfig strictly reads a configuration.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("bridge config: %w", err)
	}
	return &c, c.Validate()
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	u, err := url.Parse(c.PlatformURL)
	if c.Format != ConfigFormat || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" && u.Path != "/" {
		return fmt.Errorf("bridge config must be %s with platform_url http(s)://host:port", ConfigFormat)
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			return errors.New("plain http is accepted for a platform on host loopback only")
		}
	}
	if c.TokenFile == "" || !contract.ValidName(c.Target) {
		return errors.New("bridge config needs token_file and target")
	}
	if c.MaxResults < 0 || c.MaxResults > contract.MaxQueryLimit || c.MaxWaitSeconds < 0 || c.MaxWaitSeconds > 60 || c.MaxRawBytes < 0 || c.MaxRawBytes > ceilingRaw {
		return fmt.Errorf("bridge limits: max_results <= %d, max_wait_seconds <= 60, max_raw_bytes <= %d", contract.MaxQueryLimit, ceilingRaw)
	}
	return nil
}

func (c *Config) maxResults() int {
	if c.MaxResults == 0 {
		return defaultResults
	}
	return c.MaxResults
}

func (c *Config) maxWait() int {
	if c.MaxWaitSeconds == 0 {
		return defaultWait
	}
	return c.MaxWaitSeconds
}

func (c *Config) maxRaw() int64 {
	if c.MaxRawBytes == 0 {
		return defaultRaw
	}
	return c.MaxRawBytes
}

// Bridge serves one principal.
type Bridge struct {
	cfg     *Config
	api     *apiclient.Client
	token   string
	http    *http.Client
	who     contract.Whoami
	granted map[string]bool
	tools   []string
}

// New authenticates the configured principal and refuses any role other
// than reader or defender: the bridge never carries administrative,
// producer, executor or custodian authority.
func New(ctx context.Context, cfg *Config, transport http.RoundTripper) (*Bridge, error) {
	info, err := os.Stat(cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must be readable by its owner only", cfg.TokenFile)
	}
	token, err := apiclient.ReadTokenFile(cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	base := strings.TrimSuffix(cfg.PlatformURL, "/")
	b := &Bridge{cfg: cfg, api: apiclient.New(base, token, transport), token: token, http: &http.Client{Transport: transport}, granted: map[string]bool{}}
	if err := b.api.Do(ctx, http.MethodGet, "/v1/whoami", nil, &b.who); err != nil {
		return nil, fmt.Errorf("the platform did not accept the bridge's credential: %w", err)
	}
	switch b.who.Principal.Role {
	case contract.RoleReader, contract.RoleDefender:
	default:
		return nil, fmt.Errorf("principal %s has role %s; the bridge serves reader or defender principals only", b.who.Principal.Name, b.who.Principal.Role)
	}
	var grants contract.GrantList
	if err := b.api.Do(ctx, http.MethodGet, "/v1/grants", nil, &grants); err != nil {
		return nil, err
	}
	for _, g := range grants.Grants {
		if g.Status != "active" {
			continue
		}
		for _, c := range g.Capabilities {
			b.granted[c] = true
		}
	}
	return b, nil
}

// Tools lists the advertised tool names.
func (b *Bridge) Tools() []string { return append([]string(nil), b.tools...) }

type handler func(ctx context.Context, args map[string]any) (any, error)

func (b *Bridge) add(s *mcp.Server, name, description string, schema map[string]any, h handler) {
	b.tools = append(b.tools, name)
	schema["type"] = "object"
	if _, ok := schema["properties"]; !ok {
		schema["properties"] = map[string]any{}
	}
	schema["additionalProperties"] = false
	s.AddTool(&mcp.Tool{Name: name, Description: description, InputSchema: schema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args := map[string]any{}
		if len(req.Params.Arguments) > 0 {
			if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
				return errorResult("invalid_arguments", "arguments must be a JSON object", 0), nil
			}
		}
		props := schema["properties"].(map[string]any)
		for k := range args {
			if _, ok := props[k]; !ok {
				return errorResult("invalid_arguments", "unknown argument "+k, 0), nil
			}
		}
		if req, ok := schema["required"].([]string); ok {
			for _, k := range req {
				if _, ok := args[k]; !ok {
					return errorResult("invalid_arguments", "missing argument "+k, 0), nil
				}
			}
		}
		out, err := h(ctx, args)
		if err != nil {
			var ae *apiclient.Error
			if errors.As(err, &ae) {
				return errorResult(string(ae.Body.Code), ae.Body.Message, ae.Status), nil
			}
			if errors.Is(err, context.Canceled) {
				return nil, err
			}
			return errorResult("bridge_error", err.Error(), 0), nil
		}
		data, _ := json.Marshal(out)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}, StructuredContent: json.RawMessage(data)}, nil
	})
}

func errorResult(code, message string, status int) *mcp.CallToolResult {
	body := map[string]any{"error": code, "message": message}
	if status != 0 {
		body["http_status"] = status
	}
	data, _ := json.Marshal(body)
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}, StructuredContent: json.RawMessage(data)}
}

// decode re-marshals args into a contract document, refusing unknown
// fields.
func decode(args map[string]any, v any) error {
	data, err := json.Marshal(args)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("arguments do not match the public schema: %w", err)
	}
	return nil
}

func str(args map[string]any, k string) string {
	s, _ := args[k].(string)
	return s
}

func num(args map[string]any, k string) int {
	switch v := args[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return 0
}

func prop(t, desc string) map[string]any { return map[string]any{"type": t, "description": desc} }

func obj(desc string) map[string]any {
	return map[string]any{"type": "object", "description": desc, "additionalProperties": true}
}

// Server builds the MCP server with the tools this principal may use.
func (b *Bridge) Server() *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "drost-sentry", Title: "Drost Sentry", Version: version.Version}, &mcp.ServerOptions{
		Instructions: "Tools of the Drost Sentry public API for principal " + b.who.Principal.Name + " (" + b.who.Principal.Role + ") on target " + b.cfg.Target +
			". Every call is authorized by the platform under this principal's standing grants; errors are returned as reported by the platform.",
	})
	id := func(desc string) map[string]any { return prop("string", desc) }
	b.add(s, "sentry_whoami", "The bridge's principal and its scope (GET /v1/whoami).", map[string]any{}, func(ctx context.Context, _ map[string]any) (any, error) {
		var w contract.Whoami
		return w, b.api.Do(ctx, http.MethodGet, "/v1/whoami", nil, &w)
	})
	b.add(s, "sentry_capabilities", "Implemented capabilities, limits and the caller's grants (GET /v1/capabilities).", map[string]any{}, func(ctx context.Context, _ map[string]any) (any, error) {
		var c contract.Capabilities
		return c, b.api.Do(ctx, http.MethodGet, "/v1/capabilities", nil, &c)
	})
	b.add(s, "sentry_list_grants", "The caller's standing grants (GET /v1/grants).", map[string]any{}, func(ctx context.Context, _ map[string]any) (any, error) {
		var g contract.GrantList
		return g, b.api.Do(ctx, http.MethodGet, "/v1/grants", nil, &g)
	})
	b.add(s, "sentry_health", "Component health as the platform observes it (GET /v1/health).", map[string]any{}, func(ctx context.Context, _ map[string]any) (any, error) {
		var h contract.Health
		return h, b.api.Do(ctx, http.MethodGet, "/v1/health", nil, &h)
	})
	b.add(s, "sentry_read_events", fmt.Sprintf("Read the event journal from a cursor (GET /v1/events). wait_seconds long-polls up to %d s; cancelling the call ends the wait. Cursors issued before a restore point answer cursor_expired.", b.cfg.maxWait()),
		map[string]any{"properties": map[string]any{"cursor": prop("string", "cursor from a previous read; empty starts at the beginning"), "limit": prop("integer", "maximum events"),
			"wait_seconds": prop("integer", "long-poll seconds"), "types": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "target": prop("string", "target (default: the configured target)")}},
		func(ctx context.Context, a map[string]any) (any, error) {
			q := url.Values{}
			q.Set("cursor", str(a, "cursor"))
			if n := num(a, "limit"); n > 0 {
				if err := b.checkLimit(n); err != nil {
					return nil, err
				}
				q.Set("limit", strconv.Itoa(n))
			}
			if w := num(a, "wait_seconds"); w > 0 {
				if w > b.cfg.maxWait() {
					return nil, &apiclient.Error{Status: http.StatusBadRequest, Body: contract.ErrorDetail{Code: contract.ErrQueryTooLarge, Message: fmt.Sprintf("wait_seconds exceeds this bridge's max_wait_seconds %d", b.cfg.maxWait())}}
				}
				q.Set("wait", strconv.Itoa(w))
			}
			if t, ok := a["types"].([]any); ok {
				var ts []string
				for _, x := range t {
					if s, ok := x.(string); ok {
						ts = append(ts, s)
					}
				}
				q.Set("types", strings.Join(ts, ","))
			}
			if t := str(a, "target"); t != "" {
				q.Set("target", t)
			}
			var page contract.EventPage
			return page, b.api.Do(ctx, http.MethodGet, "/v1/events?"+q.Encode(), nil, &page)
		})
	b.add(s, "sentry_query_observations", "Query observations (POST /v1/observations/query, drost.sentry observation-query). The target defaults to the configured one; limit is capped.",
		map[string]any{"properties": map[string]any{"query": obj("observation query: since, until, kinds, methods, route_ids, status_min, status_max, source_key, disposition, include_probes, limit, after")}},
		func(ctx context.Context, a map[string]any) (any, error) {
			q := contract.ObservationQuery{}
			if raw, ok := a["query"].(map[string]any); ok {
				if err := decode(raw, &q); err != nil {
					return nil, err
				}
			}
			if q.Target == "" {
				q.Target = b.cfg.Target
			}
			if q.Limit == 0 {
				q.Limit = b.cfg.maxResults()
			}
			if err := b.checkLimit(q.Limit); err != nil {
				return nil, err
			}
			var page contract.ObservationPage
			return page, b.api.Do(ctx, http.MethodPost, "/v1/observations/query", q, &page)
		})
	b.add(s, "sentry_get_observation", "One observation (GET /v1/observations/{evidence_id}).", map[string]any{"properties": map[string]any{"evidence_id": id("ev1_ evidence ID")}, "required": []string{"evidence_id"}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var o contract.Observation
			return o, b.api.Do(ctx, http.MethodGet, "/v1/observations/"+url.PathEscape(str(a, "evidence_id")), nil, &o)
		})
	b.add(s, "sentry_query_request_features", "Projected request features with opaque value handles (POST /v1/request-features/query).",
		map[string]any{"properties": map[string]any{"query": obj("feature query: target, evidence_ids")}, "required": []string{"query"}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var q contract.FeatureQuery
			if err := decode(a["query"].(map[string]any), &q); err != nil {
				return nil, err
			}
			if q.Target == "" {
				q.Target = b.cfg.Target
			}
			var page contract.FeaturePage
			return page, b.api.Do(ctx, http.MethodPost, "/v1/request-features/query", q, &page)
		})
	b.add(s, "sentry_get_custody", "Custody status and history of one evidence record (GET /v1/evidence/{evidence_id}/custody).", map[string]any{"properties": map[string]any{"evidence_id": id("ev1_ evidence ID")}, "required": []string{"evidence_id"}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var c json.RawMessage
			return c, b.api.Do(ctx, http.MethodGet, "/v1/evidence/"+url.PathEscape(str(a, "evidence_id"))+"/custody", nil, &c)
		})
	b.add(s, "sentry_get_transaction", "Projected manifest of a transaction (GET /v1/transactions/{request_id}).", map[string]any{"properties": map[string]any{"request_id": id("rq_ request ID")}, "required": []string{"request_id"}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var t json.RawMessage
			return t, b.api.Do(ctx, http.MethodGet, "/v1/transactions/"+url.PathEscape(str(a, "request_id")), nil, &t)
		})
	b.add(s, "sentry_list_incidents", "Incidents of a target (GET /v1/incidents).", map[string]any{"properties": map[string]any{"target": prop("string", "target (default: configured)"), "limit": prop("integer", "maximum")}},
		func(ctx context.Context, a map[string]any) (any, error) {
			q := url.Values{"target": {b.target(a)}}
			if n := num(a, "limit"); n > 0 {
				if err := b.checkLimit(n); err != nil {
					return nil, err
				}
				q.Set("limit", strconv.Itoa(n))
			}
			var l json.RawMessage
			return l, b.api.Do(ctx, http.MethodGet, "/v1/incidents?"+q.Encode(), nil, &l)
		})
	b.add(s, "sentry_get_incident", "One incident with its current revision (GET /v1/incidents/{incident_id}).", map[string]any{"properties": map[string]any{"incident_id": id("in_ incident ID")}, "required": []string{"incident_id"}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var i json.RawMessage
			return i, b.api.Do(ctx, http.MethodGet, "/v1/incidents/"+url.PathEscape(str(a, "incident_id")), nil, &i)
		})
	b.add(s, "sentry_get_incident_revision", "One incident revision (GET /v1/incidents/{incident_id}/revisions/{revision}).",
		map[string]any{"properties": map[string]any{"incident_id": id("in_ incident ID"), "revision": prop("integer", "revision")}, "required": []string{"incident_id", "revision"}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var i json.RawMessage
			return i, b.api.Do(ctx, http.MethodGet, "/v1/incidents/"+url.PathEscape(str(a, "incident_id"))+"/revisions/"+strconv.Itoa(num(a, "revision")), nil, &i)
		})
	b.add(s, "sentry_get_assessment", "One assessment (GET /v1/assessments/{assessment_id}).", map[string]any{"properties": map[string]any{"assessment_id": id("as_ assessment ID")}, "required": []string{"assessment_id"}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var x json.RawMessage
			return x, b.api.Do(ctx, http.MethodGet, "/v1/assessments/"+url.PathEscape(str(a, "assessment_id")), nil, &x)
		})
	b.add(s, "sentry_list_investigations", "Investigation records of an incident, oldest first, without their steps (GET /v1/incidents/{incident_id}/investigations).", map[string]any{"properties": map[string]any{"incident_id": id("in_ incident ID")}, "required": []string{"incident_id"}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var x json.RawMessage
			return x, b.api.Do(ctx, http.MethodGet, "/v1/incidents/"+url.PathEscape(str(a, "incident_id"))+"/investigations", nil, &x)
		})
	b.add(s, "sentry_get_investigation", "One investigation record without its steps (GET /v1/investigations/{investigation_id}).", map[string]any{"properties": map[string]any{"investigation_id": id("iv_ investigation ID")}, "required": []string{"investigation_id"}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var x json.RawMessage
			return x, b.api.Do(ctx, http.MethodGet, "/v1/investigations/"+url.PathEscape(str(a, "investigation_id")), nil, &x)
		})
	b.add(s, "sentry_list_actions", "Actions on a target (GET /v1/actions).", map[string]any{"properties": map[string]any{"target": prop("string", "target (default: configured)"), "state": prop("string", "state filter"), "limit": prop("integer", "maximum")}},
		func(ctx context.Context, a map[string]any) (any, error) {
			q := url.Values{"target": {b.target(a)}}
			if st := str(a, "state"); st != "" {
				q.Set("state", st)
			}
			if n := num(a, "limit"); n > 0 {
				if err := b.checkLimit(n); err != nil {
					return nil, err
				}
				q.Set("limit", strconv.Itoa(n))
			}
			var l contract.ActionList
			return l, b.api.Do(ctx, http.MethodGet, "/v1/actions?"+q.Encode(), nil, &l)
		})
	b.add(s, "sentry_get_action", "One action: request, authorization, applied and verified states (GET /v1/actions/{action_id}).", map[string]any{"properties": map[string]any{"action_id": id("ac_ action ID")}, "required": []string{"action_id"}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var x contract.Action
			return x, b.api.Do(ctx, http.MethodGet, "/v1/actions/"+url.PathEscape(str(a, "action_id")), nil, &x)
		})
	b.add(s, "sentry_get_action_events", "The append-only ledger of one action (GET /v1/actions/{action_id}/events).", map[string]any{"properties": map[string]any{"action_id": id("ac_ action ID")}, "required": []string{"action_id"}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var x contract.ActionEventList
			return x, b.api.Do(ctx, http.MethodGet, "/v1/actions/"+url.PathEscape(str(a, "action_id"))+"/events", nil, &x)
		})
	// Sensor evidence (E05): the same public routes as HTTP clients use.
	b.add(s, "sentry_query_sensor_observations", "Query sensor observations (POST /v1/sensor/observations/query, drost.sentry sensor-query): planes, kinds, since/until, node_uid, pod_uid, container_id, exec_id, audit_id, limit, after (a page's next). Projections carry no source bytes. The target defaults to the configured one; limit is capped.",
		map[string]any{"properties": map[string]any{"query": obj("sensor query document")}},
		func(ctx context.Context, a map[string]any) (any, error) {
			q := contract.SensorQuery{}
			if raw, ok := a["query"].(map[string]any); ok {
				if err := decode(raw, &q); err != nil {
					return nil, err
				}
			}
			if q.Target == "" {
				q.Target = b.cfg.Target
			}
			if q.Limit == 0 {
				q.Limit = b.cfg.maxResults()
			}
			if err := b.checkLimit(q.Limit); err != nil {
				return nil, err
			}
			var page contract.SensorObservationPage
			return page, b.api.Do(ctx, http.MethodPost, "/v1/sensor/observations/query", q, &page)
		})
	b.add(s, "sentry_get_sensor_observation", "One sensor observation (GET /v1/sensor/observations/{evidence_id}).", map[string]any{"properties": map[string]any{"evidence_id": id("ev1_ evidence ID")}, "required": []string{"evidence_id"}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var o contract.SensorObservation
			return o, b.api.Do(ctx, http.MethodGet, "/v1/sensor/observations/"+url.PathEscape(str(a, "evidence_id")), nil, &o)
		})
	b.add(s, "sentry_sensor_coverage", "Sensor coverage of a target per source (node or cluster) and plane: state, reason, heartbeats, probes, losses, gaps and history (GET /v1/sensor/coverage).",
		map[string]any{"properties": map[string]any{"target": prop("string", "target (default: configured)")}},
		func(ctx context.Context, a map[string]any) (any, error) {
			var c contract.SensorCoverage
			return c, b.api.Do(ctx, http.MethodGet, "/v1/sensor/coverage?"+url.Values{"target": {b.target(a)}}.Encode(), nil, &c)
		})
	if b.granted["evidence.raw_read"] {
		b.add(s, "sentry_read_raw_sensor_evidence", fmt.Sprintf("Audited raw read of one sensor record (POST /v1/sensor/evidence/{id}/access): the sealed record with its source bytes (argv, log content, audit original line) base64 encoded. Refused when the record exceeds %d bytes. Requires evidence.raw_read.", b.cfg.maxRaw()),
			map[string]any{"properties": map[string]any{"evidence_id": id("ev1_ evidence ID"), "reason": prop("string", "audited reason")}, "required": []string{"evidence_id", "reason"}},
			func(ctx context.Context, a map[string]any) (any, error) {
				var raw json.RawMessage
				if err := b.api.Do(ctx, http.MethodPost, "/v1/sensor/evidence/"+url.PathEscape(str(a, "evidence_id"))+"/access", map[string]string{"reason": str(a, "reason")}, &raw); err != nil {
					return nil, err
				}
				if int64(len(raw)) > b.cfg.maxRaw() {
					return nil, &apiclient.Error{Status: http.StatusBadRequest, Body: contract.ErrorDetail{Code: contract.ErrQueryTooLarge, Message: fmt.Sprintf("the raw record is %d bytes, above this bridge's max_raw_bytes %d (the access was audited)", len(raw), b.cfg.maxRaw())}}
				}
				return raw, nil
			})
	}
	if b.granted["evidence.raw_read"] {
		b.add(s, "sentry_read_raw_evidence", fmt.Sprintf("Audited raw read of one evidence record (POST /v1/evidence/{id}/access, then the body part), at most %d bytes of the part, base64 encoded. Requires evidence.raw_read.", b.cfg.maxRaw()),
			map[string]any{"properties": map[string]any{"evidence_id": id("ev1_ evidence ID"), "reason": prop("string", "audited reason"), "part": prop("string", "request_body or response_body (omit for the record only)"), "max_bytes": prop("integer", "bytes of the part to return")}, "required": []string{"evidence_id", "reason"}},
			b.readRaw)
		b.add(s, "sentry_read_investigation", "Audited read of one investigation record with its steps (POST /v1/investigations/{investigation_id}/access). Requires evidence.raw_read.",
			map[string]any{"properties": map[string]any{"investigation_id": id("iv_ investigation ID"), "reason": prop("string", "audited reason")}, "required": []string{"investigation_id", "reason"}},
			func(ctx context.Context, a map[string]any) (any, error) {
				var x json.RawMessage
				return x, b.api.Do(ctx, http.MethodPost, "/v1/investigations/"+url.PathEscape(str(a, "investigation_id"))+"/access", map[string]string{"reason": str(a, "reason")}, &x)
			})
	}
	if b.who.Principal.Role != contract.RoleDefender {
		return s
	}
	if b.granted["assessment.submit"] {
		b.add(s, "sentry_submit_assessment", "Submit an assessment (POST /v1/assessments, drost.sentry.assessment-request).", map[string]any{"properties": map[string]any{"assessment": obj("assessment request document")}, "required": []string{"assessment"}},
			func(ctx context.Context, a map[string]any) (any, error) {
				var x json.RawMessage
				return x, b.api.Do(ctx, http.MethodPost, "/v1/assessments", a["assessment"], &x)
			})
		b.add(s, "sentry_submit_investigation", "Record how this agent investigated an incident revision: its steps, outcome and counts (POST /v1/investigations, drost.sentry.investigation-request). The record authorises nothing.", map[string]any{"properties": map[string]any{"investigation": obj("investigation request document")}, "required": []string{"investigation"}},
			func(ctx context.Context, a map[string]any) (any, error) {
				var x json.RawMessage
				return x, b.api.Do(ctx, http.MethodPost, "/v1/investigations", a["investigation"], &x)
			})
	}
	if b.granted["action.preview"] {
		b.add(s, "sentry_preview_action", "Platform-computed impact preview of a control; no side effects (POST /v1/actions/preview).", map[string]any{"properties": map[string]any{"preview": obj("preview request: type, target, deny or exemption")}, "required": []string{"preview"}},
			func(ctx context.Context, a map[string]any) (any, error) {
				var req contract.PreviewRequest
				if err := decode(a["preview"].(map[string]any), &req); err != nil {
					return nil, err
				}
				var p contract.ImpactPreview
				return p, b.api.Do(ctx, http.MethodPost, "/v1/actions/preview", req, &p)
			})
	}
	if b.granted["action.gateway.request_deny"] || b.granted["action.gateway.policy_exemption"] {
		b.add(s, "sentry_create_action", "Request a typed action under the caller's standing grant (POST /v1/actions, drost.sentry.action-request). idempotency_key makes a repeated request return the same action.",
			map[string]any{"properties": map[string]any{"action": obj("action request document")}, "required": []string{"action"}},
			func(ctx context.Context, a map[string]any) (any, error) {
				var req contract.ActionRequest
				if err := decode(a["action"].(map[string]any), &req); err != nil {
					return nil, err
				}
				var x contract.Action
				return x, b.api.Do(ctx, http.MethodPost, "/v1/actions", req, &x)
			})
		b.add(s, "sentry_verify_action", "Run a fresh independent verification of an applied action (POST /v1/actions/{action_id}/verify).", map[string]any{"properties": map[string]any{"action_id": id("ac_ action ID")}, "required": []string{"action_id"}},
			func(ctx context.Context, a map[string]any) (any, error) {
				var x contract.Action
				return x, b.api.Do(ctx, http.MethodPost, "/v1/actions/"+url.PathEscape(str(a, "action_id"))+"/verify", nil, &x)
			})
		b.add(s, "sentry_release_action", "Release an owned control (POST /v1/actions/{action_id}/revoke).", map[string]any{"properties": map[string]any{"action_id": id("ac_ action ID"), "reason": prop("string", "audited reason")}, "required": []string{"action_id", "reason"}},
			func(ctx context.Context, a map[string]any) (any, error) {
				var x contract.Action
				return x, b.api.Do(ctx, http.MethodPost, "/v1/actions/"+url.PathEscape(str(a, "action_id"))+"/revoke", contract.RevokeRequest{Reason: str(a, "reason")}, &x)
			})
	}
	return s
}

// checkLimit refuses, like the HTTP API does for its own bound, a limit
// above the bridge's max_results; a limit the platform refuses is passed
// through and refused there.
func (b *Bridge) checkLimit(n int) error {
	if n > b.cfg.maxResults() && n <= contract.MaxQueryLimit {
		return &apiclient.Error{Status: http.StatusBadRequest, Body: contract.ErrorDetail{Code: contract.ErrQueryTooLarge, Message: fmt.Sprintf("limit exceeds this bridge's max_results %d", b.cfg.maxResults())}}
	}
	return nil
}

func (b *Bridge) target(a map[string]any) string {
	if t := str(a, "target"); t != "" {
		return t
	}
	return b.cfg.Target
}

// readRaw performs an audited access and returns at most max bytes of one
// body part, base64 encoded.
func (b *Bridge) readRaw(ctx context.Context, a map[string]any) (any, error) {
	var raw contract.RawEvidence
	if err := b.api.Do(ctx, http.MethodPost, "/v1/evidence/"+url.PathEscape(str(a, "evidence_id"))+"/access", map[string]string{"reason": str(a, "reason")}, &raw); err != nil {
		return nil, err
	}
	out := map[string]any{"evidence_id": raw.EvidenceID, "verified": raw.Verified, "access_audit_id": raw.AccessAudit, "record": raw.Record, "durability": raw.Durability}
	part := str(a, "part")
	if part == "" {
		return out, nil
	}
	limit := b.cfg.maxRaw()
	if n := int64(num(a, "max_bytes")); n > 0 && n < limit {
		limit = n
	}
	var path string
	for _, u := range raw.BodyURLs {
		if u.Part == part {
			path = u.Path
		}
	}
	if path == "" {
		return nil, fmt.Errorf("the record has no %s part", part)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(b.cfg.PlatformURL, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+b.token)
	resp, err := b.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error contract.ErrorDetail `json:"error"`
		}
		json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e)
		return nil, &apiclient.Error{Status: resp.StatusCode, Body: e.Error}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	truncated := int64(len(data)) > limit
	if truncated {
		data = data[:limit]
	}
	sum := sha256.Sum256(data)
	out["part"] = part
	out["bytes_base64"] = base64.StdEncoding.EncodeToString(data)
	out["returned_bytes"] = len(data)
	out["truncated"] = truncated
	out["returned_sha256"] = hex.EncodeToString(sum[:])
	out["size"] = resp.Header.Get("Content-Length")
	if utf8.Valid(data) {
		out["text"] = string(data)
	}
	return out, nil
}

// Run serves MCP on stdin and stdout until the client disconnects.
func Run(ctx context.Context, cfg *Config) error {
	b, err := New(ctx, cfg, nil)
	if err != nil {
		return err
	}
	return b.Server().Run(ctx, &mcp.StdioTransport{})
}
