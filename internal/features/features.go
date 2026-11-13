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
	"encoding/json"
	"mime"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

// Version of the feature derivation. Version 2 (E02) adds the body
// representation, content encoding, fragment handles and form fields.
const Version = 2

// BodyInspectBytes bounds body trait inspection. It limits decision and
// projection work only; capture always retains the full body.
const BodyInspectBytes = 64 << 10

// Bounds on projected fields per request.
const (
	maxFields = 64
	// Body fragments: at most maxFragments in all and fragmentsPerTrait per
	// trait, each at most maxFragmentBytes.
	maxFragments      = 16
	fragmentsPerTrait = 4
	maxFragmentBytes  = 64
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
	// Body handles (E02) resolve only as body clause literals: a fragment to
	// its bytes, a form value to the field's name=value bytes as sent.
	KindBodyFragment  = contract.BodyFragmentHandleKind
	KindBodyFormValue = contract.BodyFormValueHandleKind
	KindBodyFormName  = "body_form_name"
)

var lowerB32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

type handleEntry struct {
	References uint64 `json:"references,omitempty"`
	Target     string `json:"target"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Sealed     []byte `json:"sealed"`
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
	if tx.AdmittingHTTPGroup() {
		// A grouped exchange keeps its handles in its own group, uncounted:
		// they go with the group. No read of the shared dictionary and no
		// reference count is needed at admission.
		if tx.GroupHandleWritten(h) {
			return h, nil
		}
		sealed, err := tx.SealValue("handle/"+h, []byte(value))
		if err != nil {
			return "", err
		}
		raw, err := json.Marshal(handleEntry{Target: target, Kind: kind, Name: name, Sealed: sealed})
		if err != nil {
			return "", err
		}
		return h, tx.PutGroupHandle(h, raw)
	}
	if tx.GetRaw(bucketHandles, h) != nil {
		return h, nil
	}
	sealed, err := tx.SealValue("handle/"+h, []byte(value))
	if err != nil {
		return "", err
	}
	return h, tx.Put(bucketHandles, h, handleEntry{Target: target, Kind: kind, Name: name, Sealed: sealed})
}

// groupHandle reads a handle's entry from a live HTTP evidence group.
func groupHandle(tx *store.Tx, target, handle string) (handleEntry, bool, error) {
	var e handleEntry
	raw, err := tx.GroupHandle(handle)
	if err != nil || raw == nil {
		return e, false, err
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return e, false, err
	}
	// The handle is keyed by the target, so another target cannot own it;
	// a mismatch is still reported as not found, as for the dictionary.
	e.References = 0
	return e, e.Target == target, nil
}

// Resolve returns the value behind a handle for target. A handle from another
// target, or an unknown handle, is reported as not found.
func Resolve(tx *store.Tx, target, handle string) (Resolved, bool, error) {
	var e handleEntry
	found, err := tx.Get(bucketHandles, handle, &e)
	if err != nil {
		return Resolved{}, false, err
	}
	if !found {
		// Not adopted by any durable owner: it may still be in the group of
		// the exchange that carried it.
		if e, found, err = groupHandle(tx, target, handle); err != nil {
			return Resolved{}, false, err
		}
	}
	if !found || e.Target != target {
		return Resolved{}, false, nil
	}
	v, err := tx.OpenValue("handle/"+handle, e.Sealed, 1<<20)
	if err != nil {
		return Resolved{}, false, err
	}
	return Resolved{Kind: e.Kind, Name: e.Name, Value: string(v)}, true, nil
}

// Get returns stored features for evidenceID.
// Delete removes a record's features (retention's derived history; match
// handles are shared and stay).
func Delete(tx *store.Tx, evidenceID string) error {
	if err := ReleaseHandleOwner(tx, "feature/"+evidenceID); err != nil {
		return err
	}
	return tx.Delete(bucketFeatures, evidenceID)
}

// Prefetch reads the features of evidenceIDs in one round trip where the
// backend can (store.Tx.Prefetch).
func Prefetch(tx *store.Tx, evidenceIDs []string) { tx.Prefetch(bucketFeatures, evidenceIDs) }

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
	return extendPrepared(tx, rec, evidenceID, cfg, obs, nil)
}
func extendPrepared(tx *store.Tx, rec *contract.ProducerRecord, evidenceID string, cfg contract.TargetConfig, obs *contract.Observation, prepared *preparedBody) error {
	if rec.HTTP == nil {
		return nil
	}
	f, err := derivePrepared(tx, rec, evidenceID, cfg, prepared)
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
	return derivePrepared(tx, rec, evidenceID, cfg, nil)
}
func derivePrepared(tx *store.Tx, rec *contract.ProducerRecord, evidenceID string, cfg contract.TargetConfig, prepared *preparedBody) (contract.RequestFeatures, error) {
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
	f.Body = contract.BodyFeature{Received: body.Received, Complete: body.Complete, Class: "empty",
		Representation: contract.RepresentationPayloadBytes, Partial: h.Stage == contract.StageOpen}
	if ct := firstHeader(h.Request.Headers, "Content-Type"); ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err == nil && mediaTypeRE.MatchString(mt) {
			f.Body.ContentType = mt
		}
	}
	encoding := contentEncoding(h.Request.Headers["Content-Encoding"])
	f.Body.Encoding = encoding
	if body.Retained > 0 {
		prefix, err := tx.RecordBodyPrefix(evidenceID, rec, contract.PartRequestBody, BodyInspectBytes)
		if err != nil {
			return f, err
		}
		// Always read the current authenticated prefix in this transaction.
		// Segments may have arrived after preparation. Never reuse a projection
		// of different bytes, and never reuse target configuration or handles.
		analysis := prepared
		if !analysis.matches(prefix) {
			analysis = analyzeBody(prefix)
		}
		s := analysis.shape
		f.Body.Inspected = int64(len(prefix))
		f.Body.Class = s.Class
		// Encoded bytes have no meaningful traits for payload_bytes.v1.
		if encoding == "" || encoding == "identity" {
			f.Body.ShellMeta, f.Body.SQLMeta, f.Body.Traversal = s.ShellMeta, s.SQLMeta, s.PathTraversal
			if f.Body.Fragments, err = registerFragments(tx, target, analysis.fragments); err != nil {
				return f, err
			}
			if f.Body.ContentType == "application/x-www-form-urlencoded" {
				whole := body.Complete && body.Retained == body.Received && int64(len(prefix)) == body.Retained
				if f.Body.FormFields, f.Body.FormTruncated, err = formFields(tx, target, prefix, whole); err != nil {
					return f, err
				}
			}
		}
	}
	if tx.AdmittingHTTPGroup() {
		// No ownership row and no counts: the exchange's handles are in its
		// group and leave with it. Its feature row lists them.
		return f, nil
	}
	if err := SetHandleOwner(tx, "feature/"+evidenceID, f.Target, featureHandles(f)); err != nil {
		return f, err
	}
	return f, nil
}

// contentEncoding normalizes Content-Encoding values to a lower-case comma
// list ("unrecognized" when it exceeds the projected length).
func contentEncoding(values []string) string {
	var codings []string
	for _, v := range values {
		for _, c := range strings.Split(v, ",") {
			if c = strings.ToLower(strings.TrimSpace(c)); c != "" {
				codings = append(codings, c)
			}
		}
	}
	out := strings.Join(codings, ",")
	if len(out) > 64 || !codingsRE.MatchString(out) && out != "" {
		return "unrecognized"
	}
	return out
}

var codingsRE = regexp.MustCompile(`^[a-z0-9!#$%&'*+.^_|~,-]+$`)

// fragmentTraits are the trait detectors whose matched substrings become
// body fragment handles.
var fragmentTraits = []struct {
	trait string
	re    *regexp.Regexp
}{
	{"shell_metacharacters", shellRE},
	{"sql_metacharacters", sqlRE},
	{"path_traversal", traversalRE},
	{"markup_metacharacters", markupRE},
}

// fragments registers handles for substrings of the inspected prefix that
// triggered a trait detector. A fragment is the matched bytes extended to
// the right up to a delimiter (ASCII space or control, '&') and, if still
// shorter than a body literal's minimum, to the left; at most
// maxFragmentBytes. The bytes stay sealed behind the handle.
type bodyFragment struct {
	trait, value string
	offset       int
}

// scanFragments uses the same match set for flags and bounded fragments. A
// trait remains true even when all its fragments are too short, duplicates or
// past the output limit. MatchString would scan the same prefix a second time.
func scanFragments(prefix []byte) (out []bodyFragment, shape contract.ValueShape) {
	seen := map[string]bool{}
	for _, t := range fragmentTraits {
		n := 0
		matches := t.re.FindAllIndex(prefix, 64)
		matched := len(matches) > 0
		switch t.trait {
		case "shell_metacharacters":
			shape.ShellMeta = matched
		case "sql_metacharacters":
			shape.SQLMeta = matched
		case "path_traversal":
			shape.PathTraversal = matched
		case "markup_metacharacters":
			shape.MarkupMeta = matched
		}
		for _, loc := range matches {
			if n == fragmentsPerTrait || len(out) == maxFragments {
				break
			}
			start, end := extendFragment(prefix, loc[0], loc[1])
			if end-start < contract.MinBodyLiteralBytes || seen[t.trait+"\x00"+string(prefix[start:end])] {
				continue
			}
			seen[t.trait+"\x00"+string(prefix[start:end])] = true
			out = append(out, bodyFragment{trait: t.trait, value: string(prefix[start:end]), offset: start})
			n++
		}
	}
	return out, shape
}
func registerFragments(tx *store.Tx, target string, fragments []bodyFragment) ([]contract.BodyFragment, error) {
	var out []contract.BodyFragment
	for _, f := range fragments {
		h, err := register(tx, target, KindBodyFragment, "", f.value)
		if err != nil {
			return nil, err
		}
		out = append(out, contract.BodyFragment{Handle: h, Trait: f.trait, Offset: int64(f.offset), Length: len(f.value)})
	}
	return out, nil
}

func extendFragment(b []byte, start, end int) (int, int) {
	delim := func(c byte) bool { return c <= ' ' || c == '&' || c == 0x7f }
	for end < len(b) && end-start < maxFragmentBytes && !delim(b[end]) {
		end++
	}
	for end-start < contract.MinBodyLiteralBytes && start > 0 && !delim(b[start-1]) {
		start--
	}
	return start, min(end, start+maxFragmentBytes)
}

// formFields projects application/x-www-form-urlencoded fields within the
// inspected prefix (the form adapter is used for features only; body
// clauses match payload bytes). When the prefix is not the whole body, the
// last, possibly cut, field is dropped and the list is marked truncated.
// Names are shown when safe, otherwise as handles; each value is a handle
// whose literal is the field's name=value bytes as sent, and its shape
// describes the decoded value (or the raw value when its percent-encoding
// is invalid).
func formFields(tx *store.Tx, target string, prefix []byte, whole bool) ([]contract.FieldFeature, bool, error) {
	pairs, truncated := splitForm(string(prefix), whole)
	out := []contract.FieldFeature{}
	occurrence := map[string]int{}
	for _, p := range pairs {
		occurrence[p.name]++
		ff := contract.FieldFeature{Repeated: occurrence[p.name], Shape: Shape(p.value)}
		var err error
		if p.nameDecoded && queryNameRE.MatchString(p.name) {
			ff.Name = p.name
		} else if ff.NameHandle, err = register(tx, target, KindBodyFormName, "", p.name); err != nil {
			return nil, false, err
		}
		if ff.ValueHandle, err = register(tx, target, KindBodyFormValue, p.name, p.raw); err != nil {
			return nil, false, err
		}
		out = append(out, ff)
	}
	return out, truncated, nil
}

// formPair is one application/x-www-form-urlencoded field.
type formPair struct {
	raw         string // name=value as sent
	name, value string // decoded, or raw where the percent-encoding is invalid
	nameDecoded bool
}

// splitForm splits form data into at most maxFields fields. When data is
// not the whole body, the last field may be cut and is dropped.
func splitForm(data string, whole bool) ([]formPair, bool) {
	truncated := false
	if !whole {
		truncated = true
		if i := strings.LastIndexByte(data, '&'); i >= 0 {
			data = data[:i]
		} else {
			data = ""
		}
	}
	var out []formPair
	for _, raw := range strings.Split(data, "&") {
		if raw == "" {
			continue
		}
		if len(out) == maxFields {
			return out, true
		}
		rawName, rawValue, _ := strings.Cut(raw, "=")
		p := formPair{raw: raw, name: rawName, value: rawValue}
		if name, err := url.QueryUnescape(rawName); err == nil {
			p.name, p.nameDecoded = name, true
		}
		if value, err := url.QueryUnescape(rawValue); err == nil {
			p.value = value
		}
		out = append(out, p)
	}
	return out, truncated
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
