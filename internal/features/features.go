// Package features derives the safe request-feature projection of committed
// HTTP evidence and manages opaque match handles.
//
// A match handle (mh_...) is an HMAC-SHA-256 of (target, kind, name, value)
// under a platform-held subkey, truncated to 128 bits. It is stable for the
// same value on the same target, so clients can correlate and build equality
// predicates, but it is not computable by clients and does not reveal the
// value. The platform keeps a sealed handle -> value table so it can compile
// policies; handles never resolve across targets.
package features

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"mime"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

// Version of the feature derivation.
const Version = 1

// BodyInspectBytes bounds body trait inspection. It limits decision and
// projection work only; capture always retains the full body.
const BodyInspectBytes = 64 << 10

// Bounds on projected fields per request.
const (
	maxFields = 64
)

const (
	bucketFeatures = "request_features"
	bucketHandles  = "match_handles"
)

// Handle kinds.
const (
	KindPath        = "path"
	KindRawPath     = "raw_path"
	KindHeaderValue = "header_value"
	KindQueryValue  = "query_value"
	KindHeaderName  = "header_name"
	KindQueryName   = "query_name"
)

var lowerB32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

type handleEntry struct {
	Target string `json:"target"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Sealed []byte `json:"sealed"`
}

// Resolved is the platform-internal value behind a handle.
type Resolved struct {
	Kind  string
	Name  string
	Value string
}

// Handle computes the handle for a value. It does not register it.
func Handle(key *seal.Key, target, kind, name, value string) string {
	m := hmac.New(sha256.New, key.Subkey(seal.PurposeHandle))
	for _, part := range []string{target, kind, name, value} {
		var n [4]byte
		n[0], n[1], n[2], n[3] = byte(len(part)>>24), byte(len(part)>>16), byte(len(part)>>8), byte(len(part))
		m.Write(n[:])
		m.Write([]byte(part))
	}
	return "mh_" + lowerB32.EncodeToString(m.Sum(nil)[:16])
}

// register stores the sealed value for a handle if absent.
func register(tx *store.Tx, target, kind, name, value string) (string, error) {
	h := Handle(tx.Store().Key(), target, kind, name, value)
	if tx.GetRaw(bucketHandles, h) != nil {
		return h, nil
	}
	sealed, err := tx.SealValue("handle/"+h, []byte(value))
	if err != nil {
		return "", err
	}
	return h, tx.Put(bucketHandles, h, handleEntry{Target: target, Kind: kind, Name: name, Sealed: sealed})
}

// Resolve returns the value behind a handle for target. A handle from another
// target, or an unknown handle, is reported as not found.
func Resolve(tx *store.Tx, target, handle string) (Resolved, bool, error) {
	var e handleEntry
	found, err := tx.Get(bucketHandles, handle, &e)
	if err != nil || !found || e.Target != target {
		return Resolved{}, false, err
	}
	v, err := tx.OpenValue("handle/"+handle, e.Sealed, 1<<20)
	if err != nil {
		return Resolved{}, false, err
	}
	return Resolved{Kind: e.Kind, Name: e.Name, Value: string(v)}, true, nil
}

// Get returns stored features for evidenceID.
func Get(tx *store.Tx, evidenceID string) (contract.RequestFeatures, bool, error) {
	var f contract.RequestFeatures
	found, err := tx.Get(bucketFeatures, evidenceID, &f)
	return f, found, err
}

var (
	headerNameRE = regexp.MustCompile(`^[a-z0-9!#$%&'*+.^_|~-]{1,64}$`)
	queryNameRE  = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~\[\]-]{1,64}$`)
	safeValueRE  = regexp.MustCompile(`^[A-Za-z0-9 ._/+:;=,()*-]{0,128}$`)
	mediaTypeRE  = regexp.MustCompile(`^[a-z0-9.+-]{1,64}/[a-z0-9.+-]{1,64}$`)
	extensionRE  = regexp.MustCompile(`^[a-z0-9]{1,8}$`)
)

// Extender is an ingest extender: it derives and stores features and sets
// the observation's path handle.
func Extender(tx *store.Tx, rec *contract.ProducerRecord, evidenceID string, cfg contract.TargetConfig, obs *contract.Observation) error {
	if rec.HTTP == nil {
		return nil
	}
	f, err := Derive(tx, rec, evidenceID, cfg)
	if err != nil {
		return err
	}
	if obs.HTTP != nil {
		obs.HTTP.PathHandle = f.Path.Handle
	}
	return tx.Put(bucketFeatures, evidenceID, f)
}

// Derive computes the projection and registers its handles in tx.
func Derive(tx *store.Tx, rec *contract.ProducerRecord, evidenceID string, cfg contract.TargetConfig) (contract.RequestFeatures, error) {
	h := rec.HTTP
	target := rec.Identity.Target
	f := contract.RequestFeatures{
		Format: contract.FormatRequestFeatures, EvidenceID: evidenceID, Target: target, ObservedAt: rec.ObservedAt,
		Canonicalization: contract.CanonicalizationVersion, FeatureVersion: Version,
		Method: projectedMethod(h.Request.Method), Status: h.Response.Status, ResponseOrigin: h.Response.Origin,
		SourceKey: contract.HTTPSourceKey(h), Probe: h.Probe != nil,
		Source: sourceFeature(h.ClientIdentity),
		Query:  []contract.FieldFeature{}, Headers: []contract.FieldFeature{},
	}
	rawPath, rawQuery, _ := contract.RequestTargetPath(h.Request.RequestURI)
	path := contract.CanonicalPath(rawPath)
	var err error
	if path.Determinate {
		f.Path.Handle, err = register(tx, target, KindPath, "", path.Canonical)
		f.Path.RouteIDs = cfg.MatchingRouteIDs(path.Canonical)
		f.Path.Shape = Shape(path.Canonical)
		f.Path.Segments = strings.Count(strings.Trim(path.Canonical, "/"), "/") + 1
		if path.Canonical == "/" {
			f.Path.Segments = 0
		}
		if i := strings.LastIndexByte(path.Canonical, '.'); i > strings.LastIndexByte(path.Canonical, '/') {
			if ext := strings.ToLower(path.Canonical[i+1:]); extensionRE.MatchString(ext) {
				f.Path.Extension = ext
			}
		}
	} else {
		f.Path.Handle, err = register(tx, target, KindRawPath, "", rawPath)
		f.Path.Indeterminate = path.Reason
		f.Path.RouteIDs = []string{}
		f.Path.Shape = Shape(rawPath)
	}
	if err != nil {
		return f, err
	}
	f.Path.Determinate = path.Determinate
	f.Path.Notes = path.Notes

	query := contract.CanonicalQuery(rawQuery)
	f.QueryDeterminate = query.Determinate
	occurrence := map[string]int{}
	for _, p := range query.Params {
		if len(f.Query) == maxFields {
			f.QueryTruncated = true
			break
		}
		occurrence[p.Name]++
		ff := contract.FieldFeature{Repeated: occurrence[p.Name], Shape: Shape(p.Value)}
		if queryNameRE.MatchString(p.Name) {
			ff.Name = p.Name
		} else if ff.NameHandle, err = register(tx, target, KindQueryName, "", p.Name); err != nil {
			return f, err
		}
		if ff.ValueHandle, err = register(tx, target, KindQueryValue, p.Name, p.Value); err != nil {
			return f, err
		}
		f.Query = append(f.Query, ff)
	}

	safe := map[string]bool{}
	for _, name := range cfg.SafeValueHeaders {
		safe[name] = true
	}
	names := make([]string, 0, len(h.Request.Headers))
	for name := range h.Request.Headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		lower := strings.ToLower(name)
		for i, v := range h.Request.Headers[name] {
			if len(f.Headers) == maxFields {
				f.HeadersTruncated = true
				break
			}
			ff := contract.FieldFeature{Repeated: i + 1, Shape: Shape(v)}
			if headerNameRE.MatchString(lower) {
				ff.Name = lower
			} else if ff.NameHandle, err = register(tx, target, KindHeaderName, "", lower); err != nil {
				return f, err
			}
			if ff.ValueHandle, err = register(tx, target, KindHeaderValue, lower, v); err != nil {
				return f, err
			}
			if safe[lower] && ff.Name != "" && safeValueRE.MatchString(v) {
				ff.Value = v
			}
			f.Headers = append(f.Headers, ff)
		}
	}

	body := h.Request.Body
	f.Body = contract.BodyFeature{Received: body.Received, Complete: body.Complete, Class: "empty"}
	if ct := firstHeader(h.Request.Headers, "Content-Type"); ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err == nil && mediaTypeRE.MatchString(mt) {
			f.Body.ContentType = mt
		}
	}
	if body.Retained > 0 {
		prefix, err := tx.RecordBodyPrefix(evidenceID, rec, contract.PartRequestBody, BodyInspectBytes)
		if err != nil {
			return f, err
		}
		s := Shape(string(prefix))
		f.Body.Inspected = int64(len(prefix))
		f.Body.Class = s.Class
		f.Body.ShellMeta, f.Body.SQLMeta, f.Body.Traversal = s.ShellMeta, s.SQLMeta, s.PathTraversal
	}
	return f, nil
}

// sourceFeature projects the client identity (E02).
func sourceFeature(id contract.ClientIdentity) *contract.SourceFeature {
	f := &contract.SourceFeature{Resolution: contract.ResolutionResolved, Method: id.Method, TrustRule: id.TrustRule, TrustRevision: id.TrustRevision, Reason: id.Reason}
	if f.TrustRevision == 0 {
		f.TrustRevision = 1
	}
	if f.Method == "" {
		f.Method = contract.MethodDirect
	}
	if id.Resolved() {
		f.ClientIP = id.IP
	} else {
		f.Resolution = contract.ResolutionUnresolved
	}
	return f
}

func firstHeader(h map[string][]string, name string) string {
	if v := h[name]; len(v) > 0 {
		return v[0]
	}
	return ""
}

var standardMethod = regexp.MustCompile(`^[A-Z]{1,16}$`)

func projectedMethod(m string) string {
	if standardMethod.MatchString(m) {
		return m
	}
	return "NONSTANDARD"
}

var (
	shellRE     = regexp.MustCompile("[;|`]|\\$\\(|\\$\\{|&&|\\|\\||[<>]")
	traversalRE = regexp.MustCompile(`(?i)(\.\.[/\\])|([/\\]\.\.)|(%2e%2e)|(\.\.%2f)|(%2e\.)|(\.%2e)`)
	sqlRE       = regexp.MustCompile(`(?i)(['"]\s*(or|and)\s)|(union\s+(all\s+)?select)|(\bsleep\s*\()|(\bbenchmark\s*\()|(--\s*$)|(/\*)|(;\s*(drop|delete|insert|update)\s)`)
	markupRE    = regexp.MustCompile(`(?i)(<\s*[a-z/!])|(javascript:)|(on[a-z]+\s*=)`)
	percentRE   = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
)

// Shape summarizes a value without disclosing it.
func Shape(v string) contract.ValueShape {
	s := contract.ValueShape{Length: len(v), Class: classOf(v)}
	s.ShellMeta = shellRE.MatchString(v)
	s.PathTraversal = traversalRE.MatchString(v)
	s.SQLMeta = sqlRE.MatchString(v)
	s.MarkupMeta = markupRE.MatchString(v)
	s.PercentEncoded = percentRE.MatchString(v)
	return s
}

func classOf(v string) string {
	if v == "" {
		return "empty"
	}
	if !utf8.ValidString(v) {
		return "binary"
	}
	digits, hex, alpha, alnum, b64, printable := true, true, true, true, true, true
	for _, r := range v {
		isDigit := r >= '0' && r <= '9'
		isLowerHex := r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F'
		isAlpha := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		digits = digits && isDigit
		hex = hex && (isDigit || isLowerHex)
		alpha = alpha && isAlpha
		alnum = alnum && (isAlpha || isDigit)
		b64 = b64 && (isAlpha || isDigit || r == '-' || r == '_' || r == '=')
		printable = printable && (r >= 0x20 && r != 0x7f || r == '\t' || r == '\n' || r == '\r')
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return "binary"
		}
	}
	switch {
	case digits:
		return "digits"
	case hex:
		return "hex"
	case alpha:
		return "alpha"
	case alnum:
		return "alnum"
	case b64:
		return "base64url"
	case printable:
		return "printable"
	}
	return "binary"
}
