// Command formalinventory records syntactic catalog-update entry points.
// It is a review aid, not a whole-program alias or side-effect analysis.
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
	"sort"
	"strings"
)

type site struct {
	File          string `json:"file"`
	Function      string `json:"function"`
	Line          int    `json:"line"`
	Receiver      string `json:"receiver"`
	Method        string `json:"method"`
	Domain        string `json:"domain"`
	CandidateLane string `json:"candidate_lane"`
}

func classify(path, method, function string) (string, string) {
	switch {
	case method == "Update" && path == "internal/store/group_custody_import.go" && function == "*Store.RebindImportedNativeCustody":
		return "exclusive_native_custody_import", "exclusive_startup_or_offline"
	case method == "Update" && (path == "internal/store/group_custody_seal.go" && function == "*Store.SealGroupCustody" || path == "internal/store/group_custody_seal_batch.go" && function == "*Store.SealGroupsCustody"):
		return "native_custody_seal_publication", "retention"
	case method == "Update" && path == "internal/store/group_key_filter.go" && function == "*Store.PublishGroupKeyFilter":
		return "native_identity_filter_publication", "retention"
	case method == "Update" && path == "internal/store/journal_range.go" && function == "*Store.PublishJournalRange":
		return "journal_range_index_publication", "retention"
	case method == "updateLaneContext" && path == "internal/store/archive_census.go" && function == "*Store.AdvanceArchiveSegmentCensus":
		return "archive_segment_health_census", "retention"
	case path == "internal/archive/copy_recovery.go" && function == "RetryProtectedCopy":
		return "exclusive_protected_copy_budget_recovery", "exclusive_startup_or_offline"
	case path == "internal/features/lifecycle.go" && function == "InitializeHandleActions":
		return "exclusive_lifecycle", "exclusive_startup_or_offline"
	case path == "internal/features/lifecycle.go":
		return "sensitive_literal_owner_lifecycle", "retention"
	case path == "internal/store/group_catalog.go" && (function == "*Store.PhysicalGroupDrop" || function == "*Store.physicalGroupDrop"):
		return "native_group_physical_dispatch", "retention"
	case path == "internal/store/payload_scope.go" && strings.HasSuffix(function, ".CollectArchiveEffect"):
		return "external_archive_effect_authorization", "retention"
	case path == "internal/store/group_catalog.go" || path == "internal/store/evidence_groups.go":
		return "exclusive_group_configuration", "exclusive_startup_or_offline"
	case strings.HasPrefix(path, "internal/preparedpublication/"):
		return "isolated_publication_prototype", "prototype_only"
	case strings.HasPrefix(path, "internal/lifecyclecohort/"):
		return "isolated_lifecycle_prototype", "prototype_only"
	case method == "Update" && path == "internal/platform/sizing/store.go" &&
		(function == "openStore" || function == "*store.collectSource"):
		return "separate_observation_store", "outside_platform_catalog"
	case strings.Contains(path, "/gateway/spool/") || strings.Contains(path, "/sensor/spool/"):
		return "separate_component_spool", "outside_platform_catalog"
	case strings.Contains(path, "/catalog/catalogtest/"):
		return "backend_conformance_fixture", "test_only"
	case strings.Contains(path, "/catalog/"):
		return "catalog_adapter", "backend"
	case strings.Contains(path, "/migrate/") || path == "internal/platform/recovery.go" || path == "internal/action/upgrade.go":
		return "exclusive_lifecycle", "exclusive_startup_or_offline"
	case path == "internal/store/group.go" || path == "internal/store/store.go":
		return "transaction_dispatch", "dispatch"
	case strings.Contains(path, "/retention/") || strings.Contains(path, "/archive/") || path == "internal/store/cold.go" || path == "internal/store/layout.go" || path == "internal/store/shared_gc.go":
		return "maintenance_and_external_custody", "retention"
	case path == "internal/store/evidence.go" || path == "internal/store/sensor.go" || path == "internal/store/stage.go" || path == "internal/store/replay.go":
		return "ingest_identity_and_replay", "ingest"
	case strings.Contains(path, "/detect/"):
		return "detection_and_checkpoints", "control"
	case strings.Contains(path, "/preserve/"):
		return "preservation", "control"
	case strings.Contains(path, "/auth/") || strings.Contains(path, "/action/") || strings.Contains(path, "/api/") || strings.Contains(path, "/work/"):
		return "authority_audit_and_coordination", "control"
	default:
		return "UNCLASSIFIED", "UNCLASSIFIED"
	}
}
func main() {
	write := flag.Bool("write", false, "write the reviewed inventory instead of comparing it")
	out := flag.String("out", "formal/catalog/write-sites.json", "inventory path")
	flag.Parse()
	var sites []site
	fset := token.NewFileSet()
	for _, root := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				name := fn.Name.Name
				if fn.Recv != nil {
					var b bytes.Buffer
					printer.Fprint(&b, fset, fn.Recv.List[0].Type)
					name = b.String() + "." + name
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					sel, ok := n.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					method := sel.Sel.Name
					switch method {
					case "Update", "UpdateGrouped", "UpdateCost", "update", "updateCost", "updateClass", "updateAs", "updateLane", "updateLaneContext", "updateSelection", "updateMode", "UpdateLane", "UpdateGroupedLane", "UpdateCostLane":
					default:
						return true
					}
					var b bytes.Buffer
					printer.Fprint(&b, fset, sel.X)
					path = filepath.ToSlash(path)
					domain, lane := classify(path, method, name)
					sites = append(sites, site{path, name, fset.Position(sel.Pos()).Line, b.String(), method, domain, lane})
					return true
				})
			}
			return nil
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	sort.Slice(sites, func(i, j int) bool {
		if sites[i].File != sites[j].File {
			return sites[i].File < sites[j].File
		}
		return sites[i].Line < sites[j].Line
	})
	result := struct {
		Format string `json:"format"`
		Scope  string `json:"scope"`
		Sites  []site `json:"sites"`
	}{"drost.sentry.catalog-write-inventory.v1", "syntactic selector references in non-test internal/cmd Go; candidate lane is a review classification, not implemented routing", sites}
	raw, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		panic(err)
	}
	raw = append(raw, '\n')
	unclassified := 0
	for _, s := range sites {
		if s.Domain == "UNCLASSIFIED" {
			fmt.Fprintf(os.Stderr, "unclassified update: %s:%d %s %s.%s\n", s.File, s.Line, s.Function, s.Receiver, s.Method)
			unclassified++
		}
	}
	if unclassified > 0 {
		fmt.Fprintf(os.Stderr, "%d unclassified update reference(s); inventory was not written\n", unclassified)
		os.Exit(1)
	}
	if *write {
		if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
			panic(err)
		}
		if err := os.WriteFile(*out, raw, 0o644); err != nil {
			panic(err)
		}
	} else {
		prior, err := os.ReadFile(*out)
		if err != nil || !bytes.Equal(prior, raw) {
			fmt.Fprintln(os.Stderr, "catalog write inventory changed; review and regenerate with -write")
			os.Exit(1)
		}
	}
	fmt.Printf("catalog update inventory: %d sites\n", len(sites))
}
