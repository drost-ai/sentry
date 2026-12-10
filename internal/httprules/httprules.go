// Package httprules implements pure, stateless request-side HTTP signal
// matching shared by the gateway's hit_only Shield Mode filter and the
// platform's deterministic detection engine. It never links storage, catalog,
// authentication or action packages.
package httprules

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
)

var (
	traversalRE   = regexp.MustCompile(`(\.\./)|(\.\.\\)|(/\.\.$)|(^\.\.$)`)
	encodedDotsRE = regexp.MustCompile(`(?i)(%2e%2e)|(%2e\.)|(\.%2e)|(\.\.%2f)|(\.\.%5c)|(%c0%ae)|(%252e)`)
	commandRE     = regexp.MustCompile("(?i)(;|\\||&&|\\$\\(|`)\\s*(id|whoami|uname|cat|ls|wget|curl|nc|ncat|bash|sh|ping|sleep|echo|python|perl)\\b")
	sqlRE         = regexp.MustCompile(`(?i)(['"]\s*(or|and)\s+['"]?\w+['"]?\s*=\s*['"]?\w+)|(union\s+(all\s+)?select\s)|(\bsleep\s*\(\s*\d+\s*\))|(\bbenchmark\s*\()|(;\s*drop\s+table\b)|('\s*--)`)
	sensitiveRE   = regexp.MustCompile(`(?i)(^|/)(\.env|\.git/|\.git$|\.svn/|\.hg/|\.aws/|\.ssh/|\.htpasswd|\.htaccess|id_rsa|id_ed25519|wp-config\.php|web\.config|server-status|phpinfo\.php)`)
	passwdRE      = regexp.MustCompile(`(?i)/etc/(passwd|shadow)\b`)
)

// MatchesRequest runs the built-in request-side HTTP detectors purely in
// memory with no storage access. Gateways in hit_only capture mode call it so
// built-in attack signals trigger full capture and incident escalation.
func MatchesRequest(rawPath string, path contract.PathResult, rawQuery string, reqBody []byte) bool {
	decodedPath := DecodeOnce(rawPath)
	query := LenientQuery(rawQuery)
	values := make([]string, 0, len(query)+1)
	for _, p := range query {
		values = append(values, p.Value)
	}
	if IsTextual(reqBody) {
		body := string(reqBody)
		values = append(values, body)
		if form, err := url.ParseQuery(body); err == nil {
			for _, vs := range form {
				values = append(values, vs...)
			}
		}
	}
	if PathTraversal(rawPath, decodedPath) || anyMatch(traversalRE, values) {
		return true
	}
	if anyMatch(commandRE, values) || anyMatch(sqlRE, values) {
		return true
	}
	if (path.Determinate && sensitiveRE.MatchString(path.Canonical)) || passwdRE.MatchString(decodedPath) || anyMatch(passwdRE, values) {
		return true
	}
	return false
}

// PathTraversal flags dot segments that climb above the root, encoded or
// overlong dot sequences and backslash variants.
func PathTraversal(rawPath, decodedPath string) bool {
	if encodedDotsRE.MatchString(rawPath) || strings.Contains(decodedPath, "..\\") {
		return true
	}
	for _, note := range contract.CanonicalPath(rawPath).Notes {
		if note == contract.NoteAboveRoot {
			return true
		}
	}
	return false
}

// LenientQuery splits a raw query on '&' and ';' and decodes each part
// leniently (an invalid escape keeps the raw text).
func LenientQuery(raw string) []contract.QueryParam {
	var out []contract.QueryParam
	for _, piece := range strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' }) {
		if len(out) == contract.MaxQueryParams {
			break
		}
		name, value, _ := strings.Cut(piece, "=")
		if v, err := url.QueryUnescape(value); err == nil {
			value = v
		}
		if n, err := url.QueryUnescape(name); err == nil {
			name = n
		}
		out = append(out, contract.QueryParam{Name: name, Value: value})
	}
	if decoded, err := url.QueryUnescape(raw); err == nil && raw != "" {
		out = append(out, contract.QueryParam{Name: "", Value: decoded})
	}
	return out
}

// DecodeOnce percent-decodes valid %XX byte sequences once without normalizing.
func DecodeOnce(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+2 < len(raw) && isHex(raw[i+1]) && isHex(raw[i+2]) {
			b.WriteByte(unhex(raw[i+1])<<4 | unhex(raw[i+2]))
			i += 2
			continue
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

// IsTextual reports whether a bounded byte prefix looks like text rather than binary.
func IsTextual(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	n := len(b)
	if n > 4096 {
		n = 4096
	}
	control := 0
	for _, c := range b[:n] {
		if c == 0 {
			return false
		}
		if c < 0x09 || (c > 0x0d && c < 0x20) {
			control++
		}
	}
	return control*20 < n
}

func anyMatch(re *regexp.Regexp, values []string) bool {
	for _, v := range values {
		if re.MatchString(v) {
			return true
		}
	}
	return false
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}
