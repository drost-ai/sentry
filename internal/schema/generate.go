// Package schema derives JSON Schema (draft 2020-12, as used by OpenAPI 3.1)
// from Go contract types and validates JSON documents against the generated
// schemas. The Go types are the single source of truth: published schemas,
// OpenAPI components and runtime request validation all come from them, so
// documentation and enforcement cannot drift apart.
//
// Constraints are declared with a `schema` struct tag of `;`-separated
// key=value pairs:
//
//	pattern=^[a-z]+$   enum=a|b|c   minLength=1   maxLength=64
//	min=0   max=100    minItems=1   maxItems=8    maxProperties=32
//	format=date-time   desc=free text
//	itemPattern=...    itemMaxLength=64   (applied to slice/map elements)
//
// A field without `omitempty` in its json tag is required.
package schema

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Schema is a JSON Schema document fragment.
type Schema = map[string]any

var (
	timeType = reflect.TypeOf(time.Time{})
	rawType  = reflect.TypeOf(json.RawMessage(nil))
)

// Generator accumulates named definitions for a set of Go types.
type Generator struct {
	refPrefix string
	defs      map[string]Schema
	inFlight  map[string]bool
}

// NewGenerator creates a generator whose references use refPrefix, for
// example "#/$defs/" for standalone schemas or "#/components/schemas/" for
// OpenAPI.
func NewGenerator(refPrefix string) *Generator {
	return &Generator{refPrefix: refPrefix, defs: map[string]Schema{}, inFlight: map[string]bool{}}
}

// Defs returns the accumulated named definitions.
func (g *Generator) Defs() map[string]Schema { return g.defs }

// Ref returns a reference to the definition of t, generating it if needed.
func (g *Generator) Ref(t reflect.Type) Schema {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || t == timeType || t.Name() == "" {
		return g.schemaFor(t, nil)
	}
	name := t.Name()
	if _, done := g.defs[name]; !done && !g.inFlight[name] {
		g.inFlight[name] = true
		g.defs[name] = g.structSchema(t)
		delete(g.inFlight, name)
	}
	return Schema{"$ref": g.refPrefix + name}
}

// Standalone returns a self-contained schema document for value's type.
func Standalone(id string, value any) Schema {
	g := NewGenerator("#/$defs/")
	t := reflect.TypeOf(value)
	ref := g.Ref(t)
	doc := Schema{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"$id":     id,
	}
	for k, v := range ref {
		doc[k] = v
	}
	if len(g.defs) > 0 {
		defs := Schema{}
		for k, v := range g.defs {
			defs[k] = v
		}
		doc["$defs"] = defs
	}
	return doc
}

func (g *Generator) structSchema(t reflect.Type) Schema {
	properties := Schema{}
	var required []string
	g.collectFields(t, properties, &required)
	s := Schema{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		sort.Strings(required)
		s["required"] = required
	}
	return s
}

func (g *Generator) collectFields(t reflect.Type, properties Schema, required *[]string) {
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if !field.IsExported() {
			continue
		}
		jsonTag := field.Tag.Get("json")
		if jsonTag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(jsonTag, ",")
		if field.Anonymous && name == "" {
			ft := field.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				g.collectFields(ft, properties, required)
				continue
			}
		}
		if name == "" {
			name = field.Name
		}
		tags := parseTag(field.Tag.Get("schema"))
		properties[name] = g.schemaFor(field.Type, tags)
		if !strings.Contains(opts, "omitempty") {
			*required = append(*required, name)
		}
	}
}

func (g *Generator) schemaFor(t reflect.Type, tags map[string]string) Schema {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	var s Schema
	switch {
	case t == timeType:
		s = Schema{"type": "string", "format": "date-time"}
	case t == rawType:
		s = Schema{}
	case t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8:
		// encoding/json writes a byte slice as one standard base64 string.
		s = Schema{"type": "string", "contentEncoding": "base64"}
	default:
		switch t.Kind() {
		case reflect.String:
			s = Schema{"type": "string"}
		case reflect.Bool:
			s = Schema{"type": "boolean"}
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			s = Schema{"type": "integer"}
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			s = Schema{"type": "integer", "minimum": 0}
		case reflect.Float32, reflect.Float64:
			s = Schema{"type": "number"}
		case reflect.Slice, reflect.Array:
			s = Schema{"type": "array", "items": g.itemSchema(t.Elem(), tags)}
		case reflect.Map:
			if t.Key().Kind() != reflect.String {
				panic(fmt.Sprintf("schema: map key must be string: %s", t))
			}
			s = Schema{"type": "object", "additionalProperties": g.itemSchema(t.Elem(), tags)}
		case reflect.Struct:
			if t.Name() == "" {
				s = g.structSchema(t)
			} else {
				ref := g.Ref(t)
				if len(tags) == 0 {
					return ref
				}
				s = Schema{"allOf": []any{ref}}
			}
		case reflect.Interface:
			s = Schema{}
		default:
			panic(fmt.Sprintf("schema: unsupported kind %s", t.Kind()))
		}
	}
	applyTags(s, tags)
	return s
}

// itemSchema applies element-level tags (prefixed "item") to slice/map
// elements, for example itemPattern=^[a-z]+$ or itemMaxLength=64.
func (g *Generator) itemSchema(t reflect.Type, tags map[string]string) Schema {
	itemTags := map[string]string{}
	for k, v := range tags {
		if strings.HasPrefix(k, "item") && len(k) > 4 {
			key := strings.ToLower(k[4:5]) + k[5:]
			itemTags[key] = v
		}
	}
	return g.schemaFor(t, itemTags)
}

func applyTags(s Schema, tags map[string]string) {
	for key, value := range tags {
		if strings.HasPrefix(key, "item") && len(key) > 4 {
			continue
		}
		switch key {
		case "pattern", "format":
			s[key] = value
		case "desc":
			s["description"] = value
		case "enum":
			values := strings.Split(value, "|")
			items := make([]any, len(values))
			for i, v := range values {
				items[i] = v
			}
			s["enum"] = items
		case "minLength", "maxLength", "minItems", "maxItems", "maxProperties", "minProperties":
			n, err := strconv.Atoi(value)
			if err != nil {
				panic(fmt.Sprintf("schema: %s=%q is not an integer", key, value))
			}
			s[key] = n
		case "min", "max":
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				panic(fmt.Sprintf("schema: %s=%q is not an integer", key, value))
			}
			if key == "min" {
				s["minimum"] = n
			} else {
				s["maximum"] = n
			}
		default:
			panic(fmt.Sprintf("schema: unknown tag key %q", key))
		}
	}
}

var tagKeys = map[string]bool{
	"pattern": true, "format": true, "desc": true, "enum": true, "minLength": true, "maxLength": true,
	"minItems": true, "maxItems": true, "maxProperties": true, "minProperties": true, "min": true, "max": true,
	"itemPattern": true, "itemMaxLength": true, "itemMinLength": true, "itemEnum": true,
}

// parseTag splits on ';' only where the next part starts with a known key,
// so pattern values may themselves contain ';' and '='.
func parseTag(tag string) map[string]string {
	tags := map[string]string{}
	if tag == "" {
		return tags
	}
	var parts []string
	for _, piece := range strings.Split(tag, ";") {
		key, _, _ := strings.Cut(piece, "=")
		if len(parts) == 0 || tagKeys[key] && strings.Contains(piece, "=") {
			parts = append(parts, piece)
			continue
		}
		parts[len(parts)-1] += ";" + piece
	}
	for _, part := range parts {
		key, value, ok := strings.Cut(part, "=")
		if !ok || !tagKeys[key] {
			panic(fmt.Sprintf("schema: malformed tag part %q", part))
		}
		tags[key] = value
	}
	return tags
}
