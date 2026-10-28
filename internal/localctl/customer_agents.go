package localctl

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

// AgentRecord is an onboarded external agent: a machine principal with a
// standing grant, managed with drostctl agent (outside the profile's
// declared clients, which reconcile keeps as declared).
type AgentRecord struct {
	Name        string     `json:"name"`
	PrincipalID string     `json:"principal_id"`
	Role        string     `json:"role"`
	GrantID     string     `json:"grant_id,omitempty"`
	Dir         string     `json:"dir"`
	CreatedAt   time.Time  `json:"created_at"`
	RotatedAt   *time.Time `json:"rotated_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

// AgentOptions describe a new agent.
type AgentOptions struct {
	Name         string
	Role         string
	Capabilities []string
	Modes        []string
	Constraints  contract.GrantConstraints
	Dir          string
}

// DefaultAgentConstraints bound an agent's standing grant unless the
// operator chooses otherwise.
func DefaultAgentConstraints() contract.GrantConstraints {
	return contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 3, MaxActionsPerHour: 30, MaxImpactFraction: 0.3,
		OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 6}
}

func (l Layout) agentsFile() string { return filepath.Join(l.Root, "agents.json") }

func loadAgents(l Layout) (map[string]*AgentRecord, error) {
	out := map[string]*AgentRecord{}
	data, err := os.ReadFile(l.agentsFile())
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	return out, json.Unmarshal(data, &out)
}

func saveAgents(l Layout, m map[string]*AgentRecord) error {
	return writeFile(l.agentsFile(), renderJSON(m), 0o600, true)
}

// AgentConnection is the nonsecret connection document handed to an
// agent's operator: where the API is, which token file to read, the
// principal and grant, and how to run the MCP bridge.
type AgentConnection struct {
	Format       string   `json:"format"`
	Installation string   `json:"installation"`
	PlatformURL  string   `json:"platform_url"`
	TokenFile    string   `json:"token_file"`
	Principal    string   `json:"principal"`
	PrincipalID  string   `json:"principal_id"`
	Role         string   `json:"role"`
	Target       string   `json:"target"`
	GrantID      string   `json:"grant_id,omitempty"`
	GrantRev     int      `json:"grant_revision,omitempty"`
	Capabilities []string `json:"capabilities"`
	MCPConfig    string   `json:"mcp_bridge_config"`
	Note         string   `json:"note"`
}

// CreateAgent issues a machine principal and its standing grant, and
// writes the agent's owner-only token, its connection document and the MCP
// bridge configuration to Dir. Admin powers never reach the agent.
func CreateAgent(p *Profile, o AgentOptions, out io.Writer) (*AgentConnection, error) {
	if !contract.ValidName(o.Name) {
		return nil, errors.New("agent name must match the name grammar")
	}
	if o.Role != contract.RoleDefender && o.Role != contract.RoleReader {
		return nil, errors.New("an agent is a reader or a defender principal")
	}
	for _, c := range p.Clients {
		if c.Name == o.Name {
			return nil, fmt.Errorf("%s is a client the profile declares; choose another agent name", o.Name)
		}
	}
	l := p.Layout()
	agents, err := loadAgents(l)
	if err != nil {
		return nil, err
	}
	if a := agents[o.Name]; a != nil && a.RevokedAt == nil {
		return nil, fmt.Errorf("agent %s exists (principal %s); rotate or revoke it", o.Name, a.PrincipalID)
	}
	dir, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	admin, err := p.adminClient()
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	var issued contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: o.Name, Role: o.Role}, &issued); err != nil {
		return nil, fmt.Errorf("create principal: %w", err)
	}
	tokenFile := filepath.Join(dir, "token")
	if err := writeFile(tokenFile, []byte(issued.Token+"\n"), 0o600, true); err != nil {
		return nil, err
	}
	rec := &AgentRecord{Name: o.Name, PrincipalID: issued.Principal.PrincipalID, Role: o.Role, Dir: dir, CreatedAt: time.Now().UTC()}
	conn := &AgentConnection{Format: "drost.sentry.agent-connection.v1", Installation: p.Installation, PlatformURL: p.Addresses().HostPlatformURL, TokenFile: tokenFile,
		Principal: o.Name, PrincipalID: rec.PrincipalID, Role: o.Role, Target: p.Target.ID, Capabilities: o.Capabilities, MCPConfig: filepath.Join(dir, "sentry-mcp.json"),
		Note: "Keep the token file readable by the agent's user only. The agent acts under this grant without asking for approval per action; the platform enforces its scope, limits and expiry."}
	if o.Capabilities == nil {
		o.Capabilities = []string{}
	}
	var grant contract.Grant
	spec := contract.GrantSpec{Principal: rec.PrincipalID, Targets: []string{p.Target.ID}, Capabilities: o.Capabilities, Modes: o.Modes, Constraints: o.Constraints, Note: "drostctl agent " + o.Name}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, &grant); err != nil {
		admin.Do(ctx, "POST", "/v1/admin/principals/"+rec.PrincipalID+"/revoke", contract.RevokeRequest{Reason: "grant creation failed"}, nil)
		os.Remove(tokenFile)
		return nil, fmt.Errorf("create grant (the principal was revoked again): %w", err)
	}
	rec.GrantID, conn.GrantID, conn.GrantRev = grant.GrantID, grant.GrantID, grant.Revision
	conn.Capabilities = grant.Capabilities
	bridge := map[string]any{"format": "drost.sentry.mcp-bridge-config.v1", "platform_url": conn.PlatformURL, "token_file": tokenFile, "principal": o.Name, "target": p.Target.ID}
	if err := writeFile(conn.MCPConfig, renderJSON(bridge), 0o600, true); err != nil {
		return nil, err
	}
	if err := writeFile(filepath.Join(dir, "agent.json"), renderJSON(conn), 0o600, true); err != nil {
		return nil, err
	}
	example := map[string]any{"mcpServers": map[string]any{"drost-sentry": map[string]any{"command": "sentry-mcp", "args": []string{"serve", "-config", conn.MCPConfig}}}}
	if err := writeFile(filepath.Join(dir, "mcp-client-example.json"), renderJSON(example), 0o600, true); err != nil {
		return nil, err
	}
	agents[o.Name] = rec
	if err := saveAgents(l, agents); err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "agent %s: principal %s (%s), grant %s r%d [%s] on %s; files in %s\n", o.Name, rec.PrincipalID, o.Role, grant.GrantID, grant.Revision, strings.Join(grant.Capabilities, ", "), p.Target.ID, dir)
	return conn, nil
}

// ListAgents returns the onboarded agents with their platform state.
func ListAgents(p *Profile) ([]map[string]any, error) {
	agents, err := loadAgents(p.Layout())
	if err != nil {
		return nil, err
	}
	admin, err := p.adminClient()
	if err != nil {
		return nil, err
	}
	var principals contract.PrincipalList
	if err := admin.Do(context.Background(), "GET", "/v1/admin/principals", nil, &principals); err != nil {
		return nil, err
	}
	status := map[string]contract.Principal{}
	for _, pr := range principals.Principals {
		status[pr.PrincipalID] = pr
	}
	names := make([]string, 0, len(agents))
	for n := range agents {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []map[string]any
	for _, n := range names {
		a := agents[n]
		pr := status[a.PrincipalID]
		out = append(out, map[string]any{"name": n, "principal_id": a.PrincipalID, "role": a.Role, "grant_id": a.GrantID, "status": pr.Status, "token_hint": pr.TokenHint, "dir": a.Dir,
			"created_at": a.CreatedAt, "rotated_at": a.RotatedAt, "revoked_at": a.RevokedAt})
	}
	return out, nil
}

// RotateAgent issues a new token; the old one stops working at once.
func RotateAgent(p *Profile, name string, out io.Writer) error {
	l := p.Layout()
	agents, err := loadAgents(l)
	if err != nil {
		return err
	}
	a := agents[name]
	if a == nil || a.RevokedAt != nil {
		return fmt.Errorf("no active agent %s", name)
	}
	admin, err := p.adminClient()
	if err != nil {
		return err
	}
	var issued contract.IssuedCredential
	if err := admin.Do(context.Background(), "POST", "/v1/admin/principals/"+a.PrincipalID+"/rotate", nil, &issued); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(a.Dir, "token"), []byte(issued.Token+"\n"), 0o600, true); err != nil {
		return err
	}
	now := time.Now().UTC()
	a.RotatedAt = &now
	fmt.Fprintf(out, "rotated the token of %s (%s); the previous token no longer authenticates\n", name, issued.Principal.TokenHint)
	return saveAgents(l, agents)
}

// RevokeAgent revokes the agent's grant and principal and deletes its
// token file.
func RevokeAgent(p *Profile, name, reason string, out io.Writer) error {
	l := p.Layout()
	agents, err := loadAgents(l)
	if err != nil {
		return err
	}
	a := agents[name]
	if a == nil || a.RevokedAt != nil {
		return fmt.Errorf("no active agent %s", name)
	}
	admin, err := p.adminClient()
	if err != nil {
		return err
	}
	ctx := context.Background()
	if a.GrantID != "" {
		if err := admin.Do(ctx, "POST", "/v1/admin/grants/"+a.GrantID+"/revoke", contract.RevokeRequest{Reason: reason}, nil); err != nil && apiclient.Code(err) != contract.ErrConflict {
			return fmt.Errorf("revoke grant: %w", err)
		}
	}
	if err := admin.Do(ctx, "POST", "/v1/admin/principals/"+a.PrincipalID+"/revoke", contract.RevokeRequest{Reason: reason}, nil); err != nil && apiclient.Code(err) != contract.ErrConflict {
		return fmt.Errorf("revoke principal: %w", err)
	}
	os.Remove(filepath.Join(a.Dir, "token"))
	now := time.Now().UTC()
	a.RevokedAt = &now
	fmt.Fprintf(out, "revoked agent %s: grant %s and principal %s; its controls stay until they expire or are released\n", name, a.GrantID, a.PrincipalID)
	return saveAgents(l, agents)
}

// TestAgent checks the agent's connection over HTTP and, when bridge names
// a sentry-mcp binary, over MCP: it starts the bridge with the agent's
// configuration and speaks the protocol with a minimal JSON-RPC client of
// its own (not the bridge's SDK).
func TestAgent(p *Profile, name, bridge string) (map[string]any, error) {
	agents, err := loadAgents(p.Layout())
	if err != nil {
		return nil, err
	}
	a := agents[name]
	if a == nil || a.RevokedAt != nil {
		return nil, fmt.Errorf("no active agent %s", name)
	}
	token, err := apiclient.ReadTokenFile(filepath.Join(a.Dir, "token"))
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	c := apiclient.New(p.Addresses().HostPlatformURL, token, nil)
	rep := map[string]any{"agent": name}
	var who contract.Whoami
	if err := c.Do(ctx, "GET", "/v1/whoami", nil, &who); err != nil {
		return rep, fmt.Errorf("HTTP: %w", err)
	}
	var page contract.EventPage
	if err := c.Do(ctx, "GET", "/v1/events?limit=1", nil, &page); err != nil {
		return rep, fmt.Errorf("HTTP events: %w", err)
	}
	rep["http"] = map[string]any{"principal": who.Principal.Name, "role": who.Principal.Role, "grants": len(who.Grants), "events_readable": true}
	if bridge == "" {
		return rep, nil
	}
	tools, err := mcpSelfTest(ctx, bridge, filepath.Join(a.Dir, "sentry-mcp.json"))
	if err != nil {
		return rep, fmt.Errorf("MCP: %w", err)
	}
	rep["mcp"] = map[string]any{"tools": tools}
	return rep, nil
}

// mcpSelfTest runs the bridge and performs initialize, tools/list and one
// tools/call over stdio.
func mcpSelfTest(ctx context.Context, bridge, config string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bridge, "serve", "-config", config)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() { stdin.Close(); cmd.Wait() }()
	r := bufio.NewReader(stdout)
	id := 0
	rpc := func(method string, params any) (json.RawMessage, error) {
		id++
		msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		if _, err := stdin.Write(append(msg, '\n')); err != nil {
			return nil, err
		}
		for {
			line, err := r.ReadBytes('\n')
			if err != nil {
				return nil, err
			}
			var resp struct {
				ID     *int            `json:"id"`
				Result json.RawMessage `json:"result"`
				Error  *struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if json.Unmarshal(line, &resp) != nil || resp.ID == nil || *resp.ID != id {
				continue
			}
			if resp.Error != nil {
				return nil, fmt.Errorf("%s: %d %s", method, resp.Error.Code, resp.Error.Message)
			}
			return resp.Result, nil
		}
	}
	if _, err := rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "drostctl-agent-test", "version": "1"}}); err != nil {
		return nil, err
	}
	note, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	stdin.Write(append(note, '\n'))
	res, err := rpc("tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var list struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	json.Unmarshal(res, &list)
	var names []string
	for _, t := range list.Tools {
		names = append(names, t.Name)
	}
	res, err = rpc("tools/call", map[string]any{"name": "sentry_whoami", "arguments": map[string]any{}})
	if err != nil {
		return names, err
	}
	var call struct {
		IsError bool `json:"isError"`
	}
	json.Unmarshal(res, &call)
	if call.IsError {
		return names, errors.New("sentry_whoami failed through the bridge")
	}
	return names, nil
}
