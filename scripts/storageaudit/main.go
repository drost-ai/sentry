// Command storageaudit inventories serialized field declarations for the hot
// evidence path. It proves declaration coverage, not semantic necessity: public
// whole-value contracts and runtime consumers still require explicit review.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

type field struct {
	GoName   string `json:"go_name"`
	JSONName string `json:"json_name"`
	GoType   string `json:"go_type"`
	Line     int    `json:"line"`
	Comment  string `json:"comment,omitempty"`
	Embedded bool   `json:"embedded,omitempty"`
}
type declaration struct {
	Type   string  `json:"type"`
	File   string  `json:"file"`
	Line   int     `json:"line"`
	Fields []field `json:"fields"`
}

func main() {
	out := flag.String("out", "", "output path (stdout if empty)")
	flag.Parse()
	dirs := []string{"internal/contract", "internal/store", "internal/archive", "internal/sensors", "internal/features", "internal/retention", "internal/work", "internal/preserve", "internal/keys", "internal/action", "internal/detect", "internal/auth", "internal/assessments", "internal/investigations"}
	roots := map[string]bool{"store.recordEntry": true, "store.blobMeta": true, "store.stagedBlob": true, "archive.Custody": true, "archive.Segment": true, "archive.Manifest": true, "archive.ManifestEntry": true, "features.handleEntry": true, "sensors.planeState": true, "retention.Intent": true, "work.Item": true, "work.Lease": true, "archive.recordItem": true, "archive.indexedCursor": true, "archive.indexedSweep": true}
	for _, name := range []string{
		"archive.PartInfo", "archive.SkippedRecord", "archive.ManifestPart",
		"preserve.Segment", "preserve.Preserved", "keys.Binding", "keys.WrappedKey",
		"store.sharedFileFacts", "store.sharedEnvelopeLocation", "store.sharedFileRow", "store.SharedPayloadStatus",
		"action.actionRecord", "action.policyHead", "action.setState", "action.setSnapshot", "action.snapshotPolicy", "action.targetFlags", "action.storedPreview", "action.idemEntry", "action.executorInstance",
		"detect.signalState", "detect.incidentState", "detect.failure", "detect.sourceState", "auth.principalRecord",
		"assessments.IdemEntry", "assessments.stored", "assessments.content",
		"investigations.IdemEntry", "investigations.stored", "investigations.content",
	} {
		roots[name] = true
	}
	// Every contract struct is inventoried: raw records, safe projections and
	// response wrappers must not be mistaken for unused data merely because a
	// detector never selects a particular field by name.
	var types []declaration
	fset := token.NewFileSet()
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			panic(err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
			if err != nil {
				panic(err)
			}
			for _, d := range f.Decls {
				g, ok := d.(*ast.GenDecl)
				if !ok {
					continue
				}
				for _, s := range g.Specs {
					t, ok := s.(*ast.TypeSpec)
					if !ok {
						continue
					}
					st, ok := t.Type.(*ast.StructType)
					if !ok {
						continue
					}
					name := f.Name.Name + "." + t.Name.Name
					if f.Name.Name != "contract" && !roots[name] {
						continue
					}
					row := declaration{Type: name, File: filepath.ToSlash(path), Line: fset.Position(t.Pos()).Line}
					row.Fields = serializedFields(fset, st)
					if len(row.Fields) > 0 {
						types = append(types, row)
					}
				}
			}
		}
	}
	sort.Slice(types, func(i, j int) bool { return types[i].Type < types[j].Type })
	value := struct {
		Format, Scope string
		Declarations  []declaration
	}{"drost.sentry.storage-field-inventory.v2", "selected serialized declarations including exported default JSON names and embedded declaration markers; embedded fields are not flattened, not all declarations are stored and no field is automatically classified unused", types}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		panic(err)
	}
	raw = append(raw, '\n')
	if *out == "" {
		fmt.Print(string(raw))
	} else if err := os.WriteFile(*out, raw, 0o644); err != nil {
		panic(err)
	}
}

// serializedFields includes encoding/json's default exported field names.
// Embedded declarations are explicit markers: review their own declaration to
// follow promoted members rather than silently treating them as absent.
func serializedFields(fset *token.FileSet, st *ast.StructType) []field {
	var out []field
	for _, x := range st.Fields.List {
		tag := ""
		if x.Tag != nil {
			raw, err := strconv.Unquote(x.Tag.Value)
			if err != nil {
				panic(err)
			}
			tag = reflect.StructTag(raw).Get("json")
		}
		key := strings.Split(tag, ",")[0]
		if key == "-" {
			continue
		}
		var b bytes.Buffer
		printer.Fprint(&b, fset, x.Type)
		comment := ""
		if x.Doc != nil {
			comment = strings.TrimSpace(x.Doc.Text())
		}
		if len(x.Names) == 0 {
			out = append(out, field{GoName: b.String(), JSONName: key, GoType: b.String(), Line: fset.Position(x.Pos()).Line, Comment: comment, Embedded: true})
			continue
		}
		for _, n := range x.Names {
			if !ast.IsExported(n.Name) {
				continue
			}
			j := key
			if j == "" {
				j = n.Name
			}
			out = append(out, field{GoName: n.Name, JSONName: j, GoType: b.String(), Line: fset.Position(x.Pos()).Line, Comment: comment})
		}
	}
	return out
}
