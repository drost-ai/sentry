package schema

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type inner struct {
	Name string `json:"name" schema:"pattern=^[a-z]+$;maxLength=8"`
}

type sample struct {
	ID       string              `json:"id" schema:"pattern=^s_[0-9]{3}$"`
	Kind     string              `json:"kind" schema:"enum=alpha|beta"`
	Count    int                 `json:"count" schema:"min=1;max=10"`
	Seq      uint64              `json:"seq"`
	When     time.Time           `json:"when"`
	Tags     []string            `json:"tags,omitempty" schema:"maxItems=2;itemMaxLength=3"`
	Inner    *inner              `json:"inner,omitempty"`
	Headers  map[string][]string `json:"headers,omitempty" schema:"maxProperties=2"`
	Extra    json.RawMessage     `json:"extra,omitempty"`
	Note     string              `json:"note,omitempty" schema:"desc=free; text"`
	internal string
}

func decode(t *testing.T, doc string) any {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(doc))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestStandaloneSchemaShape(t *testing.T) {
	doc := Standalone("https://schemas.example.invalid/sample.json", sample{})
	defs := doc["$defs"].(Schema)
	s := defs["sample"].(Schema)
	if s["additionalProperties"] != false {
		t.Fatal("objects must reject unknown properties")
	}
	required := strings.Join(s["required"].([]string), ",")
	if required != "count,id,kind,seq,when" {
		t.Fatalf("required = %s", required)
	}
	props := s["properties"].(Schema)
	if props["note"].(Schema)["description"] != "free; text" {
		t.Fatalf("desc not preserved: %v", props["note"])
	}
	if props["tags"].(Schema)["items"].(Schema)["maxLength"] != 3 {
		t.Fatalf("item tags not applied: %v", props["tags"])
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(doc); err != nil {
		t.Fatal(err)
	}
}

func TestValidatorAcceptsAndRejects(t *testing.T) {
	v := NewValidator(Standalone("x", sample{}))
	good := `{"id":"s_001","kind":"alpha","count":3,"seq":18446744073709551615,"when":"2026-10-24T12:00:00Z","tags":["a"],"inner":{"name":"ok"},"headers":{"A":["1"]},"extra":{"any":[1,2]}}`
	if violations := v.Validate(decode(t, good)); len(violations) != 0 {
		t.Fatalf("valid document rejected: %v", violations)
	}
	cases := map[string]string{
		"unknown property":     `{"id":"s_001","kind":"alpha","count":3,"seq":1,"when":"2026-10-24T12:00:00Z","bogus":1}`,
		"missing required":     `{"kind":"alpha","count":3,"seq":1,"when":"2026-10-24T12:00:00Z"}`,
		"pattern":              `{"id":"s_1","kind":"alpha","count":3,"seq":1,"when":"2026-10-24T12:00:00Z"}`,
		"enum":                 `{"id":"s_001","kind":"gamma","count":3,"seq":1,"when":"2026-10-24T12:00:00Z"}`,
		"maximum":              `{"id":"s_001","kind":"alpha","count":11,"seq":1,"when":"2026-10-24T12:00:00Z"}`,
		"negative uint":        `{"id":"s_001","kind":"alpha","count":3,"seq":-1,"when":"2026-10-24T12:00:00Z"}`,
		"fractional integer":   `{"id":"s_001","kind":"alpha","count":2.5,"seq":1,"when":"2026-10-24T12:00:00Z"}`,
		"exponent integer":     `{"id":"s_001","kind":"alpha","count":1e0,"seq":1,"when":"2026-10-24T12:00:00Z"}`,
		"date-time":            `{"id":"s_001","kind":"alpha","count":3,"seq":1,"when":"yesterday"}`,
		"maxItems":             `{"id":"s_001","kind":"alpha","count":3,"seq":1,"when":"2026-10-24T12:00:00Z","tags":["a","b","c"]}`,
		"item maxLength":       `{"id":"s_001","kind":"alpha","count":3,"seq":1,"when":"2026-10-24T12:00:00Z","tags":["abcd"]}`,
		"nested pattern":       `{"id":"s_001","kind":"alpha","count":3,"seq":1,"when":"2026-10-24T12:00:00Z","inner":{"name":"BAD"}}`,
		"nested unknown":       `{"id":"s_001","kind":"alpha","count":3,"seq":1,"when":"2026-10-24T12:00:00Z","inner":{"name":"ok","x":1}}`,
		"maxProperties":        `{"id":"s_001","kind":"alpha","count":3,"seq":1,"when":"2026-10-24T12:00:00Z","headers":{"a":[],"b":[],"c":[]}}`,
		"wrong type":           `{"id":5,"kind":"alpha","count":3,"seq":1,"when":"2026-10-24T12:00:00Z"}`,
		"null for non-null":    `{"id":"s_001","kind":"alpha","count":3,"seq":1,"when":"2026-10-24T12:00:00Z","tags":null}`,
		"top-level non-object": `[1,2,3]`,
	}
	for name, doc := range cases {
		if violations := v.Validate(decode(t, doc)); len(violations) == 0 {
			t.Errorf("%s: invalid document accepted", name)
		}
	}
}

func TestValidatorBoundsViolationCount(t *testing.T) {
	v := NewValidator(Standalone("x", sample{}))
	var b strings.Builder
	b.WriteString(`{`)
	for i := 0; i < 500; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"unknown`)
		b.WriteString(strings.Repeat("x", i%7))
		b.WriteString(string(rune('a' + i%26)))
		b.WriteString(`":1`)
	}
	b.WriteString(`}`)
	if violations := v.Validate(decode(t, b.String())); len(violations) > maxViolations {
		t.Fatalf("violations not bounded: %d", len(violations))
	}
}
