package mcp_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// moduleRoot walks up from this file to the directory that holds go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above " + file)
		}
		dir = parent
	}
}

// allowedReservedCodes lists the codes in the MCP-reserved range that mcpx may
// write. Add a code here only when the spec defines it.
var allowedReservedCodes = map[int]string{
	// HeaderMismatch row of the error-code table in the 2026-07-28 spec:
	// https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#server-validation
	-32020: "HeaderMismatch",
}

// TestErrorCodes_StayOutOfTheSpecReservedRange fails when non-test code holds
// an integer literal that the 2026-07-28 spec reserves or retired:
// -32020 to -32099 is reserved for the MCP specification, and -32002 (resource
// not found) was replaced by -32602.
// https://modelcontextprotocol.io/specification/2026-07-28/changelog
func TestErrorCodes_StayOutOfTheSpecReservedRange(t *testing.T) {
	root := moduleRoot(t)
	fset := token.NewFileSet()
	checked := 0
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			checked++
			rel, _ := filepath.Rel(root, path)
			ast.Inspect(f, func(n ast.Node) bool {
				var lit *ast.BasicLit
				neg := false
				switch x := n.(type) {
				case *ast.UnaryExpr:
					if b, ok := x.X.(*ast.BasicLit); ok && x.Op == token.SUB {
						lit, neg = b, true
					}
				case *ast.BasicLit:
					lit = x
				}
				if lit == nil || lit.Kind != token.INT {
					return true
				}
				v, perr := strconv.ParseInt(lit.Value, 0, 64)
				if perr != nil {
					return true
				}
				if neg {
					v = -v
				}
				pos := fset.Position(n.Pos())
				switch {
				case v == -32002:
					t.Errorf("%s:%d: code -32002 is retired; the 2026-07-28 spec says resource not found is -32602 (changelog, minor change 6)", rel, pos.Line)
				case v >= -32099 && v <= -32020:
					if _, ok := allowedReservedCodes[int(v)]; !ok {
						t.Errorf("%s:%d: code %d is in -32020..-32099, which the 2026-07-28 spec reserves for the MCP specification (changelog, minor change 12); use -32000..-32019 or add the spec's own code to allowedReservedCodes", rel, pos.Line, v)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 20 {
		t.Fatalf("only %d source files checked; the walk is not finding the code", checked)
	}
}
