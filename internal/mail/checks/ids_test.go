package checks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestFindingContract parses every check file and enforces, per file:
//   - report.CheckResult{} literals set ID (kebab-case) and Refs;
//   - report.Finding{} literals set ID (kebab-case literal, or an expression);
//   - user-facing text (Title, Detail, Remediation, Summary) is English.
//
// Run one file: go test ./internal/mail/checks -run 'TestFindingContract/dmarc.go'
func TestFindingContract(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		t.Run(path, func(t *testing.T) { checkFile(t, path) })
	}
}

var (
	kebab = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	// Leftovers from MailChecker's Italian text: accented letters and common words.
	italian = regexp.MustCompile(`[àèéìòù]|\b(nessun[oa]?|dominio|destinazione|indirizz[oi]|configurat[oa]|pubblica|consegna|verifica|della|degli|questo|questa|server di|non è|può)\b`)
	prose   = map[string]bool{"Title": true, "Detail": true, "Remediation": true, "Summary": true}
)

func checkFile(t *testing.T, path string) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			switch typeName(n.Type) {
			case "report.CheckResult":
				fields := keyed(n)
				if !validID(fields["ID"]) {
					t.Errorf("%s: CheckResult needs ID (kebab-case)", fset.Position(n.Pos()))
				}
				if fields["Refs"] == nil {
					t.Errorf("%s: CheckResult needs Refs (RFC, vendor doc)", fset.Position(n.Pos()))
				}
			case "report.Finding":
				if !validID(keyed(n)["ID"]) {
					t.Errorf("%s: Finding needs ID (kebab-case)", fset.Position(n.Pos()))
				}
			}
			for key, val := range keyed(n) {
				if prose[key] {
					assertEnglish(t, fset, val)
				}
			}
		case *ast.AssignStmt: // res.Summary = "..."
			for i, lhs := range n.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok && prose[sel.Sel.Name] && i < len(n.Rhs) {
					assertEnglish(t, fset, n.Rhs[i])
				}
			}
		}
		return true
	})
}

func typeName(e ast.Expr) string {
	if sel, ok := e.(*ast.SelectorExpr); ok {
		if pkg, ok := sel.X.(*ast.Ident); ok {
			return pkg.Name + "." + sel.Sel.Name
		}
	}
	return ""
}

func keyed(lit *ast.CompositeLit) map[string]ast.Expr {
	out := map[string]ast.Expr{}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok {
				out[k.Name] = kv.Value
			}
		}
	}
	return out
}

// validID accepts a kebab-case string literal, or any non-literal expression
// (a helper may pass the ID through; its callers are literals checked here).
func validID(e ast.Expr) bool {
	if e == nil {
		return false
	}
	lit, ok := e.(*ast.BasicLit)
	if !ok {
		return true
	}
	s, err := strconv.Unquote(lit.Value)
	return err == nil && kebab.MatchString(s)
}

func assertEnglish(t *testing.T, fset *token.FileSet, e ast.Expr) {
	ast.Inspect(e, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if s, err := strconv.Unquote(lit.Value); err == nil && italian.MatchString(strings.ToLower(s)) {
				t.Errorf("%s: non-English text %q", fset.Position(lit.Pos()), s)
			}
		}
		return true
	})
}
