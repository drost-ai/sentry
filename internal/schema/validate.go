package schema

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Violation is one schema failure at a JSON Pointer-like location.
type Violation struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (v Violation) String() string { return v.Path + ": " + v.Message }

// maxViolations bounds the error list returned for hostile documents.
const maxViolations = 16

// Validator checks decoded JSON (from json.Decoder with UseNumber) against the
// subset of JSON Schema this package generates.
type Validator struct {
	root Schema
	defs map[string]Schema
}

// NewValidator builds a validator for doc. Definitions are resolved from
// doc["$defs"] and from any extra definition maps (for OpenAPI components).
func NewValidator(doc Schema, extra ...map[string]Schema) *Validator {
	defs := map[string]Schema{}
	if raw, ok := doc["$defs"].(Schema); ok {
		for k, v := range raw {
			if s, ok := v.(Schema); ok {
				defs[k] = s
			}
		}
	}
	for _, m := range extra {
		for k, v := range m {
			defs[k] = v
		}
	}
	return &Validator{root: doc, defs: defs}
}

// Validate returns at most maxViolations violations; nil means valid.
func (v *Validator) Validate(value any) []Violation {
	var out []Violation
	v.check(v.root, value, "", &out, 0)
	return out
}

var regexCache sync.Map

func compiled(pattern string) *regexp.Regexp {
	if re, ok := regexCache.Load(pattern); ok {
		return re.(*regexp.Regexp)
	}
	re := regexp.MustCompile(pattern)
	regexCache.Store(pattern, re)
	return re
}

func (v *Validator) add(out *[]Violation, path, format string, args ...any) {
	if len(*out) < maxViolations {
		if path == "" {
			path = "/"
		}
		*out = append(*out, Violation{Path: path, Message: fmt.Sprintf(format, args...)})
	}
}

func (v *Validator) resolve(ref string) (Schema, bool) {
	i := strings.LastIndex(ref, "/")
	if i < 0 {
		return nil, false
	}
	s, ok := v.defs[ref[i+1:]]
	return s, ok
}

func (v *Validator) check(s Schema, value any, path string, out *[]Violation, depth int) {
	if len(*out) >= maxViolations {
		return
	}
	if depth > 64 {
		v.add(out, path, "schema nesting too deep")
		return
	}
	if ref, ok := s["$ref"].(string); ok {
		target, found := v.resolve(ref)
		if !found {
			v.add(out, path, "unresolved reference %s", ref)
			return
		}
		v.check(target, value, path, out, depth+1)
		return
	}
	if all, ok := s["allOf"].([]any); ok {
		for _, sub := range all {
			if subSchema, ok := sub.(Schema); ok {
				v.check(subSchema, value, path, out, depth+1)
			}
		}
	}
	if t, ok := s["type"].(string); ok && !typeMatches(t, value) {
		v.add(out, path, "expected %s, got %s", t, jsonType(value))
		return
	}
	if enum, ok := s["enum"].([]any); ok {
		matched := false
		for _, candidate := range enum {
			if fmt.Sprint(candidate) == fmt.Sprint(value) {
				matched = true
				break
			}
		}
		if !matched {
			v.add(out, path, "value is not one of the allowed values")
		}
	}
	switch typed := value.(type) {
	case string:
		v.checkString(s, typed, path, out)
	case json.Number:
		v.checkNumber(s, typed, path, out)
	case []any:
		if n, ok := intOf(s["minItems"]); ok && len(typed) < n {
			v.add(out, path, "expected at least %d items", n)
		}
		if n, ok := intOf(s["maxItems"]); ok && len(typed) > n {
			v.add(out, path, "expected at most %d items", n)
			return
		}
		if items, ok := s["items"].(Schema); ok {
			for i, item := range typed {
				v.check(items, item, fmt.Sprintf("%s/%d", path, i), out, depth+1)
			}
		}
	case map[string]any:
		v.checkObject(s, typed, path, out, depth)
	}
}

func (v *Validator) checkString(s Schema, value, path string, out *[]Violation) {
	length := utf8.RuneCountInString(value)
	if n, ok := intOf(s["minLength"]); ok && length < n {
		v.add(out, path, "shorter than %d characters", n)
	}
	if n, ok := intOf(s["maxLength"]); ok && length > n {
		v.add(out, path, "longer than %d characters", n)
		return
	}
	if p, ok := s["pattern"].(string); ok && !compiled(p).MatchString(value) {
		v.add(out, path, "does not match pattern %s", p)
	}
	if f, ok := s["format"].(string); ok && f == "date-time" {
		if _, err := time.Parse(time.RFC3339Nano, value); err != nil {
			v.add(out, path, "not an RFC 3339 date-time")
		}
	}
}

func (v *Validator) checkNumber(s Schema, value json.Number, path string, out *[]Violation) {
	if t, _ := s["type"].(string); t == "integer" {
		if _, err := value.Int64(); err != nil {
			// Accept large unsigned values that still parse exactly.
			if f, ferr := value.Float64(); ferr != nil || f != math.Trunc(f) || strings.ContainsAny(string(value), ".eE") {
				v.add(out, path, "not an integer")
				return
			}
		}
	}
	f, err := value.Float64()
	if err != nil {
		v.add(out, path, "not a number")
		return
	}
	if n, ok := floatOf(s["minimum"]); ok && f < n {
		v.add(out, path, "less than minimum %v", n)
	}
	if n, ok := floatOf(s["maximum"]); ok && f > n {
		v.add(out, path, "greater than maximum %v", n)
	}
}

func (v *Validator) checkObject(s Schema, value map[string]any, path string, out *[]Violation, depth int) {
	if n, ok := intOf(s["maxProperties"]); ok && len(value) > n {
		v.add(out, path, "more than %d properties", n)
		return
	}
	for _, name := range stringList(s["required"]) {
		if _, present := value[name]; !present {
			v.add(out, path+"/"+escape(name), "required property missing")
		}
	}
	properties, _ := s["properties"].(Schema)
	keys := make([]string, 0, len(value))
	for k := range value {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		child := path + "/" + escape(key)
		if prop, ok := properties[key].(Schema); ok {
			v.check(prop, value[key], child, out, depth+1)
			continue
		}
		switch extra := s["additionalProperties"].(type) {
		case bool:
			if !extra {
				v.add(out, child, "unknown property")
			}
		case Schema:
			v.check(extra, value[key], child, out, depth+1)
		}
	}
}

func escape(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

func typeMatches(t string, value any) bool {
	switch t {
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "integer", "number":
		_, ok := value.(json.Number)
		if !ok {
			_, ok = value.(float64)
		}
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "null":
		return value == nil
	}
	return false
}

func jsonType(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number, float64:
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return fmt.Sprintf("%T", value)
}

func stringList(v any) []string {
	switch list := v.(type) {
	case []string:
		return list
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func intOf(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	}
	return 0, false
}

func floatOf(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}
