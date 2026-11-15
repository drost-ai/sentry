package api

import (
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
)

// Scope loads the caller's effective grants.
func (c *Call) Scope() (auth.Scope, error) {
	var scope auth.Scope
	err := c.server.opts.Store.View(func(tx *store.Tx) error {
		var err error
		scope, err = auth.LoadScope(tx, c.Principal, c.server.opts.Store.Now())
		return err
	})
	return scope, err
}

func (s *Server) whoami(c *Call) (contract.Whoami, error) {
	scope, err := c.Scope()
	if err != nil {
		return contract.Whoami{}, err
	}
	return contract.Whoami{Principal: c.Principal, Grants: scope.Grants}, nil
}

func (s *Server) registerIdentity() {
	s.Handle("whoami", func(c *Call) (any, error) { return s.whoami(c) })
	s.Handle("getCapabilities", func(c *Call) (any, error) {
		who, err := s.whoami(c)
		if err != nil {
			return nil, err
		}
		capabilities := append([]contract.CapabilityEntry{}, contract.LocalFoundationCapabilities...)
		status, note := contract.StatusUnavailable, "Grouped retirement is disabled; legacy evidence retention applies."
		if s.opts.Store.GroupRetention() != nil {
			status = contract.StatusUnqualified
			note = "Explicit grouped sensor admission and group journal enabled. Current owner, source, custody, consumer and per-owner protection fences apply. E08 sustained/aged capacity qualification is pending."
		}
		capabilities = append(capabilities, contract.CapabilityEntry{ID: "evidence.group_retirement.v1", Area: "evidence", Status: status, Note: note})
		return contract.Capabilities{
			Format:        contract.FormatCapabilities,
			APIVersion:    contract.APIVersion,
			Installation:  s.opts.Store.Installation(),
			Profile:       "local-foundation",
			Build:         s.opts.Build,
			SchemaFormats: contract.SchemaFormats,
			Capabilities:  capabilities,
			Actions:       contract.ImplementedActions(),
			EventTypes:    contract.EventTypes,
			Limits:        contract.DefaultLimits(),
			Canonicalize:  contract.CanonicalizationVersion,
			Caller:        &who,
		}, nil
	})
	s.Handle("getHealth", func(c *Call) (any, error) { return s.healthDoc(c) })
	s.Handle("getMetrics", func(c *Call) (any, error) {
		h, err := s.healthDoc(c)
		if err != nil {
			return nil, err
		}
		w := c.Writer
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, renderMetrics(h))
		return nil, nil
	})
	s.Handle("listGrants", func(c *Call) (any, error) {
		var grants []contract.Grant
		err := s.opts.Store.View(func(tx *store.Tx) error {
			var err error
			grants, err = auth.GrantsFor(tx, c.Principal.PrincipalID)
			return err
		})
		return contract.GrantList{Grants: grants}, err
	})
}

func (s *Server) registerAdmin() {
	a := s.opts.Auth
	s.Handle("createPrincipal", func(c *Call) (any, error) {
		var req contract.CreatePrincipalRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return a.CreatePrincipal(c.Principal, req)
	})
	s.Handle("listPrincipals", func(c *Call) (any, error) {
		list, err := a.ListPrincipals()
		return contract.PrincipalList{Principals: list}, err
	})
	s.Handle("rotatePrincipal", func(c *Call) (any, error) {
		return a.RotatePrincipal(c.Principal, c.Param("principal_id"))
	})
	s.Handle("revokePrincipal", func(c *Call) (any, error) {
		var req contract.RevokeRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return a.RevokePrincipal(c.Principal, c.Param("principal_id"), req.Reason, func(tx *store.Tx, p contract.Principal) error {
			targets, err := action.TargetsWithControlsBy(tx, p.PrincipalID)
			if err != nil {
				return err
			}
			return s.authorityChanged(tx, targets, false)
		})
	})
	s.Handle("createGrant", func(c *Call) (any, error) {
		var spec contract.GrantSpec
		if err := c.DecodeJSON(&spec); err != nil {
			return nil, err
		}
		if err := requireGrantCapabilities(spec); err != nil {
			return nil, err
		}
		return a.CreateGrant(c.Principal, spec)
	})
	s.Handle("listAdminGrants", func(c *Call) (any, error) {
		grants, err := a.AllGrants()
		return contract.GrantList{Grants: grants}, err
	})
	s.Handle("reviseGrant", func(c *Call) (any, error) {
		var spec contract.GrantSpec
		if err := c.DecodeJSON(&spec); err != nil {
			return nil, err
		}
		if err := requireGrantCapabilities(spec); err != nil {
			return nil, err
		}
		return a.ReviseGrant(c.Principal, c.Param("grant_id"), spec, func(tx *store.Tx, prev, next contract.Grant) error {
			return s.authorityChanged(tx, append(append([]string{}, prev.Targets...), next.Targets...), false)
		})
	})
	s.Handle("revokeGrant", func(c *Call) (any, error) {
		var req contract.RevokeRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return a.RevokeGrant(c.Principal, c.Param("grant_id"), req.Reason, s.onGrantRevoked)
	})
	s.Handle("getGatewayMembership", func(c *Call) (any, error) {
		if err := contract.RequireCapability("actions.multi_gateway_rollout"); err != nil {
			return nil, err
		}
		var out contract.GatewayMembership
		err := s.opts.Store.View(func(tx *store.Tx) error {
			if _, err := targets.Get(tx, c.Param("target")); err != nil {
				return err
			}
			var err error
			out, err = action.Membership(tx, c.Param("target"))
			return err
		})
		return out, err
	})
	s.Handle("putGatewayMembership", func(c *Call) (any, error) {
		if err := contract.RequireCapability("actions.multi_gateway_rollout"); err != nil {
			return nil, err
		}
		var m contract.GatewayMembership
		if err := c.DecodeJSON(&m); err != nil {
			return nil, err
		}
		if m.Target != c.Param("target") {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "body target does not match the path")
		}
		var out contract.GatewayMembership
		var res action.MembershipChange
		err := s.opts.Store.Update(func(tx *store.Tx) error {
			if _, err := targets.Get(tx, m.Target); err != nil {
				return err
			}
			var err error
			out, res, err = s.actions.SetMembership(tx, c.Principal, m)
			return err
		})
		if err == nil && s.verifier != nil {
			// Controls the new membership completed, and those whose
			// verification it retired, are verified through every member
			// gateway.
			for _, id := range append(res.Applied, res.Stale.Verify...) {
				s.verifier.Enqueue(id, false)
			}
			for _, id := range append(res.Reverted, res.Stale.Release...) {
				s.verifier.Enqueue(id, true)
			}
		}
		return out, err
	})
	s.Handle("putTargetConfig", func(c *Call) (any, error) {
		var cfg contract.TargetConfig
		if err := c.DecodeJSON(&cfg); err != nil {
			return nil, err
		}
		if cfg.Target != c.Param("target") {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "body target does not match the path")
		}
		if err := requireTargetCapabilities(cfg); err != nil {
			return nil, err
		}
		var out contract.TargetConfig
		err := s.opts.Store.Update(func(tx *store.Tx) error {
			before, err := targets.Get(tx, cfg.Target)
			if err != nil {
				return err
			}
			if out, err = targets.Put(tx, c.Principal, cfg); err != nil {
				return err
			}
			// A changed protected scope is distributed content: executors
			// must receive a new set revision even if no control is revoked.
			scopeChanged := !reflect.DeepEqual(action.ProtectedScope(before), action.ProtectedScope(out))
			return s.authorityChanged(tx, []string{cfg.Target}, scopeChanged)
		})
		return out, err
	})
	s.Handle("getTargetConfig", func(c *Call) (any, error) {
		if !contract.ValidName(c.Param("target")) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "invalid target")
		}
		var out contract.TargetConfig
		err := s.opts.Store.View(func(tx *store.Tx) error {
			var err error
			out, err = targets.Get(tx, c.Param("target"))
			return err
		})
		return out, err
	})
	s.Handle("readAudit", func(c *Call) (any, error) {
		after, _ := strconv.ParseUint(c.Request.URL.Query().Get("after"), 10, 64)
		limit, _ := strconv.Atoi(c.Request.URL.Query().Get("limit"))
		if limit <= 0 || limit > 500 {
			limit = 100
		}
		page := contract.AuditPage{Entries: []contract.AuditEntry{}, Next: after}
		err := s.opts.Store.View(func(tx *store.Tx) error {
			// A read is run again on a fresh snapshot if a group slot it had
			// not read yet was retired under it (Store.View): start over.
			page.Entries, page.Next = page.Entries[:0], after
			return tx.ForEach("audit", "", store.SeqKey(after), func(_ string, raw []byte) error {
				var e contract.AuditEntry
				if err := jsonUnmarshal(raw, &e); err != nil {
					return err
				}
				page.Entries = append(page.Entries, e)
				page.Next = e.Sequence
				if len(page.Entries) == limit {
					return store.ErrStop
				}
				return nil
			})
		})
		return page, err
	})
}

// GrantRevokedHook releases controls owned under a revoked grant. It is set
// by the action service (PF-08); until then revocation only changes the grant.
type GrantRevokedHook func(tx *store.Tx, g contract.Grant) error

// authorityChanged revalidates active controls on targets inside an
// authority change, so the change and its consequences commit together.
func (s *Server) authorityChanged(tx *store.Tx, targets []string, force bool) error {
	if s.actions == nil {
		return nil
	}
	return s.actions.Reconcile(tx, targets, force)
}

func (s *Server) onGrantRevoked(tx *store.Tx, g contract.Grant) error {
	if s.grantRevoked != nil {
		return s.grantRevoked(tx, g)
	}
	return nil
}

// requireGrantCapabilities refuses capabilities whose enforcement is not
// implemented in this build.
func requireGrantCapabilities(spec contract.GrantSpec) error {
	for _, c := range spec.Capabilities {
		switch c {
		case contract.CapSourcePredicate:
			if err := contract.RequireCapability("actions.source_predicate"); err != nil {
				return err
			}
		case contract.CapBodyPredicate:
			if err := contract.RequireCapability("actions.body_content_patch"); err != nil {
				return err
			}
		}
	}
	return nil
}

// requireTargetCapabilities refuses target configuration the platform could
// not honor in this build.
func requireTargetCapabilities(cfg contract.TargetConfig) error {
	if ci := cfg.ClientIdentity; ci != nil {
		switch ci.Profile {
		case contract.TrustProxyV2:
			if err := contract.RequireCapability("capture.proxy_protocol_v2"); err != nil {
				return err
			}
		case contract.TrustL7Append:
			if err := contract.RequireCapability("capture.trusted_l7_header"); err != nil {
				return err
			}
		}
	}
	if cfg.BodyInspection != nil {
		return contract.RequireCapability("actions.body_content_patch")
	}
	return nil
}

// healthDoc is the caller's view of component health.
func (s *Server) healthDoc(c *Call) (contract.Health, error) {
	h := contract.Health{Status: "ok", ServerTime: s.opts.Store.Now(), Components: []contract.ComponentHealth{}}
	now := s.opts.Store.Now()
	h.Components = append(h.Components, contract.ComponentHealth{Component: "platform", Status: "ok", LastSeen: &now, Detail: "catalog open (the archive component reports archival)"})
	if s.health != nil {
		scope, err := c.Scope()
		if err != nil {
			return h, err
		}
		targets := scope.Targets()
		if c.Principal.Target != "" {
			targets = append(targets, c.Principal.Target)
		}
		h.Components = append(h.Components, s.health(targets, c.Principal.Role == contract.RoleAdmin)...)
	}
	for _, comp := range h.Components {
		if comp.Status != "ok" {
			h.Status = "degraded"
		}
	}
	return h, nil
}

// renderMetrics renders a health view as Prometheus text. The only label
// is the component name (at most 32 per view, named by configuration), so
// cardinality is bounded; details stay in the health document.
func renderMetrics(h contract.Health) string {
	var b strings.Builder
	b.WriteString("# HELP sentry_component_status Component status as the platform observes it: 1 ok, 0 otherwise (see sentry_component_state).\n# TYPE sentry_component_status gauge\n")
	for _, c := range h.Components {
		v := 0
		if c.Status == "ok" {
			v = 1
		}
		fmt.Fprintf(&b, "sentry_component_status{component=%q} %d\n", c.Component, v)
	}
	b.WriteString("# HELP sentry_component_state Component state: 0 ok, 1 degraded, 2 unknown, 3 unavailable.\n# TYPE sentry_component_state gauge\n")
	for _, c := range h.Components {
		state := map[string]int{"ok": 0, "degraded": 1, "unknown": 2, "unavailable": 3}[c.Status]
		fmt.Fprintf(&b, "sentry_component_state{component=%q} %d\n", c.Component, state)
	}
	b.WriteString("# HELP sentry_component_last_seen_age_seconds Seconds since the component was last seen (absent when never seen).\n# TYPE sentry_component_last_seen_age_seconds gauge\n")
	for _, c := range h.Components {
		if c.LastSeen != nil {
			fmt.Fprintf(&b, "sentry_component_last_seen_age_seconds{component=%q} %.3f\n", c.Component, h.ServerTime.Sub(*c.LastSeen).Seconds())
		}
	}
	return b.String()
}
