package architecture

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// rerunCalls are the store calls whose callback may run more than once: a
// read is started over on a fresh snapshot when a group slot it had not read
// yet was retired under it, and a write is retried after a serialization
// failure (store.View, store.Update, and the store's own wrappers of them).
var rerunCalls = map[string]bool{"View": true, "view": true, "viewContext": true, "custodyView": true, "Update": true, "UpdateGrouped": true, "UpdateLane": true, "UpdateGroupedLane": true, "update": true}

// A callback that may run again must not carry anything over from an
// earlier run: anything it accumulates into a variable declared outside it
// (append, ++, +=, map writes) must be reset at its start. This finds such
// accumulation without a reset in the callbacks of rerunCalls. It reads the
// syntax only: a reset it cannot see (inside a helper) is not credited, and
// accumulation through a pointer or a helper is not found. It is a guard
// against the common mistake, not a proof.
func TestTransactionCallbacksStartOverCleanly(t *testing.T) {
	root := repoRoot(t)
	var problems []string
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "catalogtest" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !rerunCalls[sel.Sel.Name] {
				return true
			}
			inStore := filepath.Base(filepath.Dir(path)) == "store"
			for _, arg := range call.Args {
				lit, ok := arg.(*ast.FuncLit)
				if !ok || !storeTxCallback(lit, inStore) {
					continue
				}
				for _, p := range carriedOver(lit) {
					rel, _ := filepath.Rel(root, fset.Position(p.pos).Filename)
					problems = append(problems, rel+":"+itoa(fset.Position(p.pos).Line)+": "+p.what)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Errorf("%s accumulates across runs of a callback that may run again; reset it at the start of the callback", p)
	}
}

// storeTxCallback reports whether lit's first parameter is a *store.Tx (or
// *Tx inside the store package): a callback of the store's transactions or
// of a wrapper around them, not of a catalog backend's or a spool's.
func storeTxCallback(lit *ast.FuncLit, inStore bool) bool {
	params := lit.Type.Params.List
	if len(params) == 0 {
		return false
	}
	star, ok := params[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	switch t := star.X.(type) {
	case *ast.Ident:
		return inStore && t.Name == "Tx"
	case *ast.SelectorExpr:
		pkg, ok := t.X.(*ast.Ident)
		return ok && pkg.Name == "store" && t.Sel.Name == "Tx"
	}
	return false
}

type carried struct {
	pos  token.Pos
	what string
}

// carriedOver lists accumulation into outer variables in lit that is not
// preceded by a reset of the same variable among lit's top-level statements.
func carriedOver(lit *ast.FuncLit) []carried {
	outer := func(id *ast.Ident) bool {
		if id == nil || id.Obj == nil || id.Obj.Decl == nil {
			return false // package level, a field or unresolved: not judged
		}
		decl, ok := id.Obj.Decl.(ast.Node)
		return ok && (decl.Pos() < lit.Pos() || decl.Pos() > lit.End())
	}
	// Resets: top-level `x = ...` (x not on the right as an append base),
	// `x, y = ...`, `clear(x)`, recorded by the path they reset ("out",
	// "page.Entries") with the position after which they count.
	reset := map[string]token.Pos{}
	for _, stmt := range lit.Body.List {
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			if s.Tok != token.ASSIGN {
				continue
			}
			for i, lhs := range s.Lhs {
				if p := path(lhs); p != "" && !appendsTo(s.Rhs, i, len(s.Lhs), p) {
					if _, seen := reset[p]; !seen {
						reset[p] = s.Pos()
					}
				}
			}
		case *ast.ExprStmt:
			if c, ok := s.X.(*ast.CallExpr); ok {
				if f, ok := c.Fun.(*ast.Ident); ok && f.Name == "clear" && len(c.Args) == 1 {
					if p := path(c.Args[0]); p != "" {
						if _, seen := reset[p]; !seen {
							reset[p] = s.Pos()
						}
					}
				}
			}
		}
	}
	isReset := func(p string, at token.Pos) bool {
		for q, pos := range reset {
			if pos < at && (q == p || strings.HasPrefix(p, q+".")) {
				return true
			}
		}
		return false
	}
	var out []carried
	note := func(e ast.Expr, at token.Pos, how string) {
		base := baseIdent(e)
		if !outer(base) {
			return
		}
		p := path(e)
		if p == "" || isReset(p, at) {
			return
		}
		out = append(out, carried{at, how + " " + p})
	}
	ast.Inspect(lit.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.IncDecStmt:
			note(s.X, s.Pos(), s.Tok.String())
		case *ast.AssignStmt:
			switch s.Tok {
			case token.ADD_ASSIGN, token.SUB_ASSIGN, token.OR_ASSIGN:
				for _, lhs := range s.Lhs {
					note(lhs, s.Pos(), s.Tok.String())
				}
			case token.ASSIGN:
				for i, lhs := range s.Lhs {
					if idx, ok := lhs.(*ast.IndexExpr); ok {
						// A write to a slice element rewrites the same element on every run;
						// a map write may leave keys from an earlier run behind.
						if id, ok := idx.X.(*ast.Ident); ok && declaredAsMap(id) {
							note(idx.X, s.Pos(), "map write to")
						}
						continue
					}
					if p := path(lhs); p != "" && appendsTo(s.Rhs, i, len(s.Lhs), p) {
						note(lhs, s.Pos(), "append to")
					}
				}
			}
		}
		return true
	})
	return out
}

// declaredAsMap reports whether id is declared with a map literal, make of
// a map, or a map type.
func declaredAsMap(id *ast.Ident) bool {
	if id.Obj == nil {
		return false
	}
	isMap := func(e ast.Expr) bool {
		switch v := e.(type) {
		case *ast.MapType:
			return true
		case *ast.CompositeLit:
			_, ok := v.Type.(*ast.MapType)
			return ok
		case *ast.CallExpr:
			if f, ok := v.Fun.(*ast.Ident); ok && f.Name == "make" && len(v.Args) > 0 {
				_, ok := v.Args[0].(*ast.MapType)
				return ok
			}
		}
		return false
	}
	switch d := id.Obj.Decl.(type) {
	case *ast.ValueSpec:
		if d.Type != nil {
			return isMap(d.Type)
		}
		for i, n := range d.Names {
			if n.Name == id.Name && i < len(d.Values) {
				return isMap(d.Values[i])
			}
		}
	case *ast.AssignStmt:
		for i, l := range d.Lhs {
			if n, ok := l.(*ast.Ident); ok && n.Name == id.Name && i < len(d.Rhs) {
				return isMap(d.Rhs[i])
			}
		}
	}
	return false
}

// appendsTo reports whether the right-hand side for lhs number i is
// append(p, ...).
func appendsTo(rhs []ast.Expr, i, n int, p string) bool {
	if len(rhs) != n {
		return false
	}
	c, ok := rhs[i].(*ast.CallExpr)
	if !ok {
		return false
	}
	f, ok := c.Fun.(*ast.Ident)
	return ok && f.Name == "append" && len(c.Args) > 0 && path(c.Args[0]) == p
}

// path renders x, x.f or x.f.g; anything else is "".
func path(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		if p := path(v.X); p != "" {
			return p + "." + v.Sel.Name
		}
	case *ast.StarExpr:
		return path(v.X) // *p = T{} resets everything p points to
	}
	return ""
}

func baseIdent(e ast.Expr) *ast.Ident {
	for {
		switch v := e.(type) {
		case *ast.Ident:
			return v
		case *ast.SelectorExpr:
			e = v.X
		case *ast.IndexExpr:
			e = v.X
		default:
			return nil
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
