// Package ingest serves the producer plane: epoch registration, streamed
// blob staging and atomic record commits, and derives the safe projected
// observation stored with each record.
package ingest

import (
	"log/slog"
	"regexp"

	"github.com/drost-ai/sentry/internal/api"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
)

// MaxRecordBytes bounds a producer record document (headers are bounded by
// the gateway listener; this leaves room for JSON escaping).
const MaxRecordBytes = 4 << 20

// Extender adds derived rows (for example request features) inside the
// committing transaction and may enrich the projection.
type Extender func(tx *store.Tx, rec *contract.ProducerRecord, evidenceID string, cfg contract.TargetConfig, obs *contract.Observation) error

// Service implements the producer routes.
type Service struct {
	store     *store.Store
	log       *slog.Logger
	extenders []Extender
}

// New creates the ingest service.
func New(st *store.Store, log *slog.Logger) *Service {
	return &Service{store: st, log: log}
}

// AddExtender registers a projection extender.
func (s *Service) AddExtender(e Extender) { s.extenders = append(s.extenders, e) }

func binding(c *api.Call) (store.ProducerBinding, error) {
	p := c.Principal
	if p.Role != contract.RoleProducer || p.Target == "" || p.Producer == "" {
		return store.ProducerBinding{}, contract.Errorf(contract.ErrForbiddenRole, "producer principal is not bound to a target")
	}
	return store.ProducerBinding{Principal: p.PrincipalID, Target: p.Target, Producer: p.Producer}, nil
}

var shaRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Register installs the producer handlers.
func (s *Service) Register(srv *api.Server) {
	srv.Handle("registerEpoch", func(c *api.Call) (any, error) {
		b, err := binding(c)
		if err != nil {
			return nil, err
		}
		var req contract.ProducerEpochRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return s.store.RegisterEpoch(b, req.Epoch)
	})
	srv.Handle("producerState", func(c *api.Call) (any, error) {
		b, err := binding(c)
		if err != nil {
			return nil, err
		}
		return s.store.ProducerState(b)
	})
	srv.Handle("uploadBlob", func(c *api.Call) (any, error) {
		b, err := binding(c)
		if err != nil {
			return nil, err
		}
		var seq uint64
		if _, err := parseUint(c.Param("sequence"), &seq); err != nil || seq == 0 {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "sequence must be a positive integer")
		}
		sha := c.Request.Header.Get("Sentry-Content-SHA256")
		if !shaRE.MatchString(sha) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "Sentry-Content-SHA256 must be 64 lowercase hex digits")
		}
		return s.store.StageBlob(b, c.Param("epoch"), seq, c.Param("part"), sha, c.Request.Body)
	})
	srv.Handle("commitRecord", func(c *api.Call) (any, error) {
		b, err := binding(c)
		if err != nil {
			return nil, err
		}
		var rec contract.ProducerRecord
		if err := contract.Decode(c.Request.Body, MaxRecordBytes, &rec); err != nil {
			return nil, err
		}
		if err := requireRecordCapabilities(&rec); err != nil {
			return nil, err
		}
		return s.store.CommitRecord(b, &rec, s.Project)
	})
}

// requireRecordCapabilities refuses record kinds and stages whose
// processing is not implemented in this build, instead of committing
// evidence the platform would misread.
func requireRecordCapabilities(rec *contract.ProducerRecord) error {
	switch {
	case rec.Kind == contract.KindStreamSegment || rec.Stage() != contract.StageFinal:
		return contract.RequireCapability("evidence.incremental_stream_segments")
	case rec.Kind == contract.KindConnection:
		return contract.RequireCapability("evidence.connection_records")
	}
	return nil
}

func parseUint(s string, out *uint64) (bool, error) {
	var n uint64
	if s == "" || len(s) > 20 {
		return false, contract.Errorf(contract.ErrInvalidRequest, "invalid integer")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false, contract.Errorf(contract.ErrInvalidRequest, "invalid integer")
		}
		n = n*10 + uint64(r-'0')
	}
	*out = n
	return true, nil
}

var standardMethod = regexp.MustCompile(`^[A-Z]{1,16}$`)

// ProjectedMethod discloses standard uppercase method tokens only.
func ProjectedMethod(m string) string {
	if standardMethod.MatchString(m) {
		return m
	}
	return "NONSTANDARD"
}

func summary(b contract.BodyAccounting) contract.BodySummary {
	return contract.BodySummary{Declared: b.Declared, Received: b.Received, Forwarded: b.Forwarded, Retained: b.Retained, Complete: b.Complete, Termination: b.Termination}
}

// Project derives the safe observation for a record inside the commit
// transaction. Exact paths, query values, header values, forwarded claims
// and bodies are never copied into it.
func (s *Service) Project(tx *store.Tx, rec *contract.ProducerRecord, evidenceID string) (contract.Observation, error) {
	obs := contract.Observation{Gap: rec.Gap}
	cfg, err := targets.Get(tx, rec.Identity.Target)
	if err != nil {
		return obs, err
	}
	if sg := rec.Segment; sg != nil {
		obs.Segment = &contract.SegmentSummary{RequestID: sg.RequestID, Part: sg.Part, Index: sg.Index, Offset: sg.Offset, Length: sg.Length}
	}
	if c := rec.Conn; c != nil {
		obs.Source = sourceSummary(c.ClientIdentity, c.PeerIP, c.ConnectionID, &c.Listener, nil)
		obs.Connection = &contract.ConnectionSummary{Outcome: c.Outcome, ListenerKind: c.Listener.Kind, BytesRead: c.BytesRead}
		if c.TLS != nil {
			obs.Connection.TLSOutcome, obs.Connection.TLSError = c.TLS.Outcome, c.TLS.Error
		}
		if c.Proxy != nil {
			obs.Connection.ProxyOutcome = c.Proxy.Outcome
		}
	}
	if h := rec.HTTP; h != nil {
		obs.Probe = h.Probe != nil
		obs.Source = sourceSummary(h.ClientIdentity, h.Connection.PeerIP, h.Connection.ConnectionID, h.Connection.Listener, h.ForwardedClaims)
		obs.Source.Key = contract.HTTPSourceKey(h)
		rawPath, _, _ := contract.RequestTargetPath(h.Request.RequestURI)
		path := contract.CanonicalPath(rawPath)
		routes := []string{}
		if path.Determinate {
			routes = cfg.MatchingRouteIDs(path.Canonical)
		}
		matches := h.Decision.Matches
		if matches == nil {
			matches = []contract.PolicyMatch{}
		}
		obs.HTTP = &contract.HTTPSummary{
			Method: ProjectedMethod(h.Request.Method), Proto: truncate(h.Request.Proto, 16), Scheme: h.Request.Scheme,
			RouteIDs: routes, PathDeterminate: path.Determinate, Status: h.Response.Status, ResponseOrigin: h.Response.Origin,
			Disposition: h.Decision.Disposition, UpstreamReached: h.Upstream.Attempted, PolicyMatches: matches,
			Request: summary(h.Request.Body), Response: summary(h.Response.Body), Upgraded: h.Upgrade != nil,
			TLS: h.Connection.TLS != nil, DurationMS: rec.CompletedAt.Sub(rec.ObservedAt).Milliseconds(),
			RequestID: h.RequestID, Attempts: len(h.Upstream.Attempts), BodyInspection: h.Decision.Inspection,
			Modifications: h.Response.Modifications,
		}
		if h.Connection.TLS != nil {
			obs.HTTP.ALPN = h.Connection.TLS.NegotiatedALPN
		}
		obs.Stage = h.Stage
	}
	for _, e := range s.extenders {
		if err := e(tx, rec, evidenceID, cfg, &obs); err != nil {
			return obs, err
		}
	}
	return obs, nil
}

// sourceSummary projects a client identity. peer_ip is always the transport
// peer; client_ip is the qualified client address (empty when unresolved).
func sourceSummary(id contract.ClientIdentity, peerIP, connectionID string, l *contract.ListenerInfo, claims map[string][]string) *contract.SourceSummary {
	resolution := id.Method
	if !id.Resolved() {
		resolution = contract.ResolutionUnresolved
	}
	sum := &contract.SourceSummary{
		Key: contract.SourceKey(id, connectionID), PeerIP: peerIP, Resolution: resolution, ClientIP: id.IP,
		ForwardedClaimsPresent: len(claims) > 0, ForwardedClaimHeaders: len(claims), UnresolvedReason: id.Reason,
	}
	if id.TrustRule != contract.DirectTrustRule || id.TrustRevision > 1 {
		sum.TrustRule, sum.TrustRevision = id.TrustRule, id.TrustRevision
	}
	if l != nil {
		sum.ListenerKind = l.Kind
	}
	return sum
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
