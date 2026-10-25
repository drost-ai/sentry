package contract

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

// Canonicalization version recorded with every feature projection and policy
// decision. Changing these rules requires a new version.
const CanonicalizationVersion = "drost.sentry.http-canon.v1"

// Indeterminate reasons. A request whose path or query is indeterminate is
// never treated as a clean non-match by a policy; the policy's on_indeterminate
// setting decides.
const (
	ReasonNotOriginForm    = "not_origin_form"
	ReasonInvalidEscape    = "invalid_escape"
	ReasonEncodedSlash     = "encoded_slash"
	ReasonEncodedBackslash = "encoded_backslash"
	ReasonBackslash        = "backslash"
	ReasonNUL              = "nul_byte"
	ReasonControl          = "control_character"
	ReasonDoubleEncoding   = "double_encoding"
	ReasonInvalidUTF8      = "invalid_utf8"
	ReasonPathParameter    = "path_parameter"
	ReasonSemicolon        = "semicolon_separator"
	ReasonTooManyParams    = "too_many_parameters"
	ReasonTooLong          = "too_long"
)

// Normalization notes (determinate but rewritten).
const (
	NotePercentDecoded   = "percent_decoded"
	NoteDotSegments      = "dot_segments_removed"
	NoteDuplicateSlashes = "duplicate_slashes_collapsed"
	NoteAboveRoot        = "dot_segments_above_root"
)

// MaxCanonicalInput bounds the work spent canonicalizing one path or query.
const MaxCanonicalInput = 16 << 10

// MaxQueryParams bounds the number of query parameters considered.
const MaxQueryParams = 256

// PathResult is the canonical form of a request path.
type PathResult struct {
	Canonical   string   `json:"canonical,omitempty"`
	Determinate bool     `json:"determinate"`
	Reason      string   `json:"reason,omitempty"`
	Notes       []string `json:"notes,omitempty"`
}

// RequestTargetPath extracts the raw (still percent-encoded) path from an
// HTTP/1.1 request-target as received, for example http.Request.RequestURI.
func RequestTargetPath(requestURI string) (path, rawQuery string, ok bool) {
	if requestURI == "*" {
		return "*", "", true
	}
	if strings.HasPrefix(requestURI, "http://") || strings.HasPrefix(requestURI, "https://") {
		u, err := url.ParseRequestURI(requestURI)
		if err != nil {
			return "", "", false
		}
		path = u.EscapedPath()
		if path == "" {
			path = "/"
		}
		return path, u.RawQuery, true
	}
	path, rawQuery, _ = strings.Cut(requestURI, "?")
	return path, rawQuery, strings.HasPrefix(path, "/")
}

// CanonicalPath decodes and normalizes a raw request path once:
//
//  1. The path must be origin-form ("/..."); "*" is kept as "*".
//  2. Raw backslashes, NUL/control bytes and ';' path parameters make the
//     path indeterminate, because upstreams interpret them differently.
//  3. Percent-escapes are decoded exactly once. Encoded '/', '\' or NUL, an
//     invalid escape, or a decoded result that still contains an escape
//     (double encoding) makes the path indeterminate.
//  4. The decoded path must be valid UTF-8.
//  5. Empty segments are collapsed and "." / ".." segments are removed per
//     RFC 3986 section 5.2.4; ".." at the root stays at the root.
//
// The comparison of canonical paths is byte-exact and case-sensitive.
func CanonicalPath(raw string) PathResult {
	if raw == "*" {
		return PathResult{Canonical: "*", Determinate: true}
	}
	if len(raw) > MaxCanonicalInput {
		return PathResult{Reason: ReasonTooLong}
	}
	if !strings.HasPrefix(raw, "/") {
		return PathResult{Reason: ReasonNotOriginForm}
	}
	var notes []string
	decoded := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '\\':
			return PathResult{Reason: ReasonBackslash}
		case c == 0:
			return PathResult{Reason: ReasonNUL}
		case c < 0x20 || c == 0x7f:
			return PathResult{Reason: ReasonControl}
		case c == ';':
			return PathResult{Reason: ReasonPathParameter}
		case c == '%':
			if i+2 >= len(raw) || !isHex(raw[i+1]) || !isHex(raw[i+2]) {
				return PathResult{Reason: ReasonInvalidEscape}
			}
			b := unhex(raw[i+1])<<4 | unhex(raw[i+2])
			switch {
			case b == '/':
				return PathResult{Reason: ReasonEncodedSlash}
			case b == '\\':
				return PathResult{Reason: ReasonEncodedBackslash}
			case b == 0:
				return PathResult{Reason: ReasonNUL}
			case b < 0x20 || b == 0x7f:
				return PathResult{Reason: ReasonControl}
			}
			decoded = append(decoded, b)
			i += 2
			notes = appendNote(notes, NotePercentDecoded)
		default:
			decoded = append(decoded, c)
		}
	}
	if containsEscape(decoded) {
		return PathResult{Reason: ReasonDoubleEncoding}
	}
	if !utf8.Valid(decoded) {
		return PathResult{Reason: ReasonInvalidUTF8}
	}
	canonical, more := removeDotSegments(string(decoded))
	notes = append(notes, more...)
	return PathResult{Canonical: canonical, Determinate: true, Notes: notes}
}

func removeDotSegments(path string) (string, []string) {
	var notes []string
	segments := strings.Split(path[1:], "/")
	out := make([]string, 0, len(segments))
	trailing := false
	for i, seg := range segments {
		last := i == len(segments)-1
		switch seg {
		case "":
			if last {
				trailing = true
			} else {
				notes = appendNote(notes, NoteDuplicateSlashes)
			}
		case ".":
			notes = appendNote(notes, NoteDotSegments)
			if last {
				trailing = true
			}
		case "..":
			notes = appendNote(notes, NoteDotSegments)
			if len(out) == 0 {
				notes = appendNote(notes, NoteAboveRoot)
			} else {
				out = out[:len(out)-1]
			}
			if last {
				trailing = true
			}
		default:
			out = append(out, seg)
		}
	}
	canonical := "/" + strings.Join(out, "/")
	if trailing && canonical != "/" {
		canonical += "/"
	}
	return canonical, notes
}

func appendNote(notes []string, note string) []string {
	for _, n := range notes {
		if n == note {
			return notes
		}
	}
	return append(notes, note)
}

func containsEscape(b []byte) bool {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isHex(b[i+1]) && isHex(b[i+2]) {
			return true
		}
	}
	return false
}

func isHex(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// PathMatches reports whether a determinate canonical path matches a route
// selector. "exact" compares bytes; "prefix" requires the selector (which
// ends in "/") to be a byte prefix of the path.
func PathMatches(op, selector, canonical string) bool {
	switch op {
	case "exact":
		return canonical == selector
	case "prefix":
		return strings.HasPrefix(canonical, selector)
	}
	return false
}

// QueryParam is one decoded query parameter, in request order.
type QueryParam struct {
	Name  string
	Value string
}

// QueryResult is the canonical decoding of a raw query string.
type QueryResult struct {
	Params      []QueryParam
	Determinate bool
	Reason      string
}

// CanonicalQuery decodes an application/x-www-form-urlencoded query string
// once. Parameters split on '&' only; a ';' anywhere makes the query
// indeterminate (frameworks disagree on it), as do invalid escapes, NUL bytes
// in names, more than MaxQueryParams parameters or oversized input. Names are
// case-sensitive; repeated names are preserved in order.
func CanonicalQuery(raw string) QueryResult {
	if raw == "" {
		return QueryResult{Determinate: true}
	}
	if len(raw) > MaxCanonicalInput {
		return QueryResult{Reason: ReasonTooLong}
	}
	if strings.Contains(raw, ";") {
		return QueryResult{Reason: ReasonSemicolon}
	}
	var params []QueryParam
	for _, piece := range strings.Split(raw, "&") {
		if piece == "" {
			continue
		}
		if len(params) == MaxQueryParams {
			return QueryResult{Reason: ReasonTooManyParams}
		}
		rawName, rawValue, _ := strings.Cut(piece, "=")
		name, err := url.QueryUnescape(rawName)
		if err != nil {
			return QueryResult{Reason: ReasonInvalidEscape}
		}
		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			return QueryResult{Reason: ReasonInvalidEscape}
		}
		if strings.IndexByte(name, 0) >= 0 {
			return QueryResult{Reason: ReasonNUL}
		}
		params = append(params, QueryParam{Name: name, Value: value})
	}
	return QueryResult{Params: params, Determinate: true}
}
