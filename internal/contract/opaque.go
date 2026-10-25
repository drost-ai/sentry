package contract

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// OpaqueValue preserves the exact bytes of a captured value that is not
// valid UTF-8. HTTP/1 header and trailer values may carry such bytes
// (obs-text), and so may a request target, but JSON strings cannot:
// encoding/json replaces each invalid byte with U+FFFD. The text field keeps
// that projection, and an OpaqueValue carries the original bytes, so the
// evidence is lossless. Field names are HTTP tokens (ASCII) and never need
// one.
//
// In Go, HTTPRequest and HTTPResponse hold the exact bytes in their text
// fields; their JSON encoding emits the projection plus opaque_values, and
// decoding restores the bytes after checking they project to the text.
type OpaqueValue struct {
	Field  string `json:"field" schema:"enum=request_uri|header|trailer"`
	Name   string `json:"name,omitempty" schema:"maxLength=262144"`
	Index  int    `json:"index" schema:"min=0;max=140000"`
	Base64 string `json:"base64" schema:"maxLength=2097152"`
}

// textProjection is what encoding/json writes for s: every byte that is not
// part of a valid UTF-8 sequence becomes U+FFFD.
func textProjection(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 {
			b.WriteRune(utf8.RuneError)
		} else {
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

func opaqueOf(field, name string, index int, value string) []OpaqueValue {
	if utf8.ValidString(value) {
		return nil
	}
	return []OpaqueValue{{Field: field, Name: name, Index: index, Base64: base64.StdEncoding.EncodeToString([]byte(value))}}
}

func opaqueFields(field string, h map[string][]string) []OpaqueValue {
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []OpaqueValue
	for _, name := range names {
		for i, v := range h[name] {
			out = append(out, opaqueOf(field, name, i, v)...)
		}
	}
	return out
}

// restoreOpaque puts exact bytes back. Each entry must name an existing
// value whose text is exactly the entry's projection, at most once.
func restoreOpaque(entries []OpaqueValue, uri *string, fields map[string]map[string][]string) error {
	seen := map[string]bool{}
	for _, e := range entries {
		key := fmt.Sprintf("%s\x00%s\x00%d", e.Field, e.Name, e.Index)
		if seen[key] {
			return fmt.Errorf("duplicate opaque value for %s", e.Field)
		}
		seen[key] = true
		raw, err := base64.StdEncoding.DecodeString(e.Base64)
		if err != nil {
			return fmt.Errorf("opaque %s value is not base64", e.Field)
		}
		exact := string(raw)
		if utf8.ValidString(exact) {
			return fmt.Errorf("opaque %s value is valid UTF-8 and belongs in the text field", e.Field)
		}
		var slot *string
		switch {
		case e.Field == "request_uri" && uri != nil && e.Name == "" && e.Index == 0:
			slot = uri
		case fields[e.Field] != nil && e.Index >= 0 && e.Index < len(fields[e.Field][e.Name]):
			slot = &fields[e.Field][e.Name][e.Index]
		default:
			return fmt.Errorf("opaque %s value names no captured value", e.Field)
		}
		if *slot != textProjection(exact) {
			return fmt.Errorf("opaque %s value does not match its text projection", e.Field)
		}
		*slot = exact
	}
	return nil
}

func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// MarshalJSON emits the text projection plus opaque_values.
func (r HTTPRequest) MarshalJSON() ([]byte, error) {
	type wire HTTPRequest
	w := wire(r)
	w.Opaque = append(opaqueOf("request_uri", "", 0, r.RequestURI), append(opaqueFields("header", r.Headers), opaqueFields("trailer", r.Trailers)...)...)
	return json.Marshal(w)
}

// UnmarshalJSON restores the exact bytes from opaque_values.
func (r *HTTPRequest) UnmarshalJSON(data []byte) error {
	type wire HTTPRequest
	var w wire
	if err := decodeStrict(data, &w); err != nil {
		return err
	}
	*r = HTTPRequest(w)
	if err := restoreOpaque(r.Opaque, &r.RequestURI, map[string]map[string][]string{"header": r.Headers, "trailer": r.Trailers}); err != nil {
		return err
	}
	r.Opaque = nil
	return nil
}

// MarshalJSON emits the text projection plus opaque_values.
func (r HTTPResponse) MarshalJSON() ([]byte, error) {
	type wire HTTPResponse
	w := wire(r)
	w.Opaque = append(opaqueFields("header", r.Headers), opaqueFields("trailer", r.Trailers)...)
	return json.Marshal(w)
}

// UnmarshalJSON restores the exact bytes from opaque_values.
func (r *HTTPResponse) UnmarshalJSON(data []byte) error {
	type wire HTTPResponse
	var w wire
	if err := decodeStrict(data, &w); err != nil {
		return err
	}
	*r = HTTPResponse(w)
	if err := restoreOpaque(r.Opaque, nil, map[string]map[string][]string{"header": r.Headers, "trailer": r.Trailers}); err != nil {
		return err
	}
	r.Opaque = nil
	return nil
}
