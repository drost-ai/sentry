package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/keys"
)

// A real persisted archive key has no json tag. The inventory must include
// every key encoding/json actually emits, including default exported names.
func TestActualArchiveSerializationHasNoInvisibleFields(t *testing.T) {
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, "../../internal/archive/archive.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var st *ast.StructType
	ast.Inspect(f, func(n ast.Node) bool {
		if x, ok := n.(*ast.TypeSpec); ok && x.Name.Name == "Segment" {
			st = x.Type.(*ast.StructType)
		}
		return true
	})
	if st == nil {
		t.Fatal("missing actual segment declaration")
	}
	fields := map[string]bool{}
	for _, f := range serializedFields(fs, st) {
		fields[f.JSONName] = true
	}
	raw, err := json.Marshal(archive.Segment{Key: &keys.WrappedKey{Provider: "local", KeyRef: "fixture"}})
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	for k := range wire {
		if !fields[k] {
			t.Errorf("persisted JSON field %q absent from declaration inventory", k)
		}
	}
	if !fields["Key"] {
		t.Fatal("untagged archive key omitted")
	}
}

func TestEmbeddedDefaultAndIgnoredJSONDeclarations(t *testing.T) {
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, "fixture.go", "package fixture; type Row struct { Embedded; Key string; A,B int; internal int; Secret string `json:\"-\"`; Name string `json:\"name,omitempty\"` }", 0)
	if err != nil {
		t.Fatal(err)
	}
	st := f.Decls[0].(*ast.GenDecl).Specs[0].(*ast.TypeSpec).Type.(*ast.StructType)
	got := serializedFields(fs, st)
	if len(got) != 5 || !got[0].Embedded || got[0].GoName != "Embedded" {
		t.Fatalf("declarations: %+v", got)
	}
	names := map[string]bool{}
	for _, f := range got {
		names[f.JSONName] = true
	}
	for _, n := range []string{"Key", "A", "B", "name"} {
		if !names[n] {
			t.Errorf("missing %s", n)
		}
	}
	if names["internal"] || names["Secret"] {
		t.Fatalf("nonserialized declaration: %+v", got)
	}
}
