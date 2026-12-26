package ssa_test

import (
	"fmt"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/nilpoona/leakhound/config"
	"github.com/nilpoona/leakhound/detector"
	leakhoundssa "github.com/nilpoona/leakhound/detector/ssa"
)

// These tests pin the cases where the SSA engine used to miss what the AST
// engine detects (or to report what it does not). Each case is one function
// body; the expected findings are "line:rule" pairs relative to that body.

const coveragePrelude = `package main

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"log/slog"
	"os"
	"strings"

	"testpkg/mylog"
	"testpkg/secret"
)

var (
	_ = cmp.Or[string]
	_ = context.Background
	_ = fmt.Sprint
	_ = log.Println
	_ = slog.Info
	_ = os.Stderr
	_ = strings.ToUpper
	_ = mylog.New
	_ = secret.Token
)

type User struct {
	Name     string
	Password string ` + "`sensitive:\"true\"`" + `
}

type svc struct{}

`

// coveragePreludeLines is the number of lines before the case body.
var coveragePreludeLines = strings.Count(coveragePrelude, "\n")

const myLogPkg = `package mylog

type Logger struct{}

func New() *Logger { return &Logger{} }

func (l *Logger) Info(msg string, args ...any) {}

func Field(key string, v any) any { return v }

func Redact(s string) string { return "***" }
`

const secretPkg = `package secret

import "log/slog"

func LogGeneric[T any](v T) { slog.Info("m", "v", v) }

func LogTwo(a, b string) { slog.Info("x", "b", b) }

func LogIt(s string) { slog.Info("x", "s", s) }

type Account struct {
	Token string ` + "`sensitive:\"true\"`" + `
}

func Token(a Account) string { return a.Token }
`

var myLogConfig = &config.Config{Targets: []config.TargetConfig{{
	Package:   "testpkg/mylog",
	Functions: []string{"New"},
	Methods:   []config.MethodConfig{{Receiver: "*Logger", Names: []string{"Info"}}},
}}}

// finding is one reported leak, as file (base name), line, column and SARIF
// rule ID. Lines in main.go are counted from the first line of the case body.
type finding struct {
	file      string
	line, col int
	rule      string
}

// key renders "line:rule" for main.go and "file:line:rule" for the helper
// packages, the format of the want lists.
func (f finding) key() string {
	if f.file == "main.go" {
		return fmt.Sprintf("%d:%s", f.line, f.rule)
	}
	return fmt.Sprintf("%s:%d:%s", f.file, f.line, f.rule)
}

func (f finding) String() string {
	return fmt.Sprintf("%s:%d:%d:%s", f.file, f.line, f.col, f.rule)
}

// analyzeSnippet builds a module whose main package is coveragePrelude +
// body and runs both engines on it: the SSA engine (built with
// ssa.GlobalDebug, as the CLI does) and the AST whole-program engine. Both
// results are in the engines' output order.
func analyzeSnippet(t *testing.T, body string, cfg *config.Config) (ssaFindings, astFindings []finding) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":           "module testpkg\n\ngo 1.22\n",
		"main.go":          coveragePrelude + body,
		"mylog/mylog.go":   myLogPkg,
		"secret/secret.go": secretPkg,
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// No NeedDeps: the standard library is not a target, so its syntax is
	// not needed (and loading it per case makes the test slow).
	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
			packages.NeedImports | packages.NeedTypes |
			packages.NeedTypesSizes | packages.NeedSyntax | packages.NeedTypesInfo,
		Dir: dir,
	}, "./...")
	if err != nil {
		t.Fatal(err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("package errors")
	}
	fset := pkgs[0].Fset
	toFinding := func(pos token.Pos, rule string) finding {
		p := fset.Position(pos)
		f := finding{file: filepath.Base(p.Filename), line: p.Line, col: p.Column, rule: detector.ToSARIFRuleID(rule)}
		if f.file == "main.go" {
			f.line -= coveragePreludeLines
		}
		return f
	}

	prog, ssaPkgs := ssautil.AllPackages(pkgs, ssa.GlobalDebug)
	for _, p := range prog.AllPackages() {
		p.Build()
	}
	a := leakhoundssa.NewSSAAnalyzer(prog, fset)
	a.SetConfig(cfg)
	// Like the CLI: analyze the module's packages, not the standard library
	// that ssautil.AllPackages builds alongside them.
	a.SetTargetPackages(ssaPkgs)
	a.Analyze()
	for _, f := range a.GetFindings() {
		ssaFindings = append(ssaFindings, toFinding(f.Pos, f.RuleID))
	}

	astCfg := cfg
	if astCfg == nil {
		astCfg = &config.Config{}
	}
	wp := detector.NewWholeProgramCollector(detector.NewWorldView(fset, pkgs), astCfg)
	wp.Collect()
	for _, f := range wp.Analyze() {
		astFindings = append(astFindings, toFinding(f.Pos, f.RuleID))
	}
	return ssaFindings, astFindings
}

func keys(fs []finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.key()
	}
	slices.Sort(out)
	return out
}

func sortedStrings(fs []finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.String()
	}
	slices.Sort(out)
	return out
}

func TestSSACoverage(t *testing.T) {
	const (
		variable = "LH0001"
		call     = "LH0002"
		whole    = "LH0003"
		field    = "LH0004"
		retPkg   = "LH0005"
		sink     = "LH0006"
	)
	tests := []struct {
		name string
		body string
		cfg  *config.Config
		want []string
		// astDiffers, when set, explains why the AST engine reports
		// something else (a case where SSA is right)
		astDiffers string
	}{
		{
			name: "slog.Log and LogAttrs, package and method",
			body: `func f(u User, ctx context.Context, l *slog.Logger) {
	slog.Log(ctx, slog.LevelInfo, "m", "p", u.Password)
	l.Log(ctx, slog.LevelInfo, "m", "p", u.Password)
	slog.LogAttrs(ctx, slog.LevelInfo, "m", slog.String("p", u.Password))
	l.LogAttrs(ctx, slog.LevelInfo, "m", slog.String("p", u.Password))
}
`,
			want: []string{"2:" + field, "3:" + field, "4:" + field, "5:" + field},
		},
		{
			name: "slog attribute wrappers",
			body: `func f(u User) {
	slog.Info("m", slog.String("p", u.Password))
	slog.Info("m", slog.Group("g", slog.String("p", u.Password)))
}
`,
			want: []string{"2:" + field, "3:" + field},
		},
		{
			name: "whole struct and containers",
			body: `func f(u User) {
	slog.Info("m", "u", u)
	slog.Info("m", slog.Any("u", u))
	fmt.Println(&u)
	slog.Info("m", "us", []User{u})
	slog.Info("m", "um", map[string]User{"a": u})
	slog.Info("m", "u", fmt.Sprintf("%+v", u))
	slog.Info("m", "names", []string{u.Name})
}
`,
			want: []string{"2:" + whole, "3:" + whole, "4:" + whole, "5:" + whole, "6:" + whole, "7:" + whole},
		},
		{
			name: "log.Logger.Output and fmt.Fprint",
			body: `func f(u User, l *log.Logger) {
	l.Output(1, u.Password)
	fmt.Fprintf(os.Stderr, "%s", u.Password)
	fmt.Fprintln(os.Stderr, u.Password)
}
`,
			want: []string{"2:" + field, "3:" + field, "4:" + field},
		},
		{
			name: "fmt.Sprint is not a log call",
			body: `func f(u User) string {
	s := fmt.Sprintf("%s", u.Password)
	return s
}
`,
			want: nil,
		},
		{
			name: "values derived from a field stay sensitive",
			body: `func f(u User) {
	s := fmt.Sprintf("%s", u.Password)
	slog.Info("m", "s", s)
	slog.Info("m", "s", strings.ToUpper(u.Password))
	slog.Info("m", "s", "pw="+u.Password)
	type secret string
	slog.Info("m", "s", secret(u.Password))
}
`,
			want:       []string{"3:" + variable, "4:" + field, "5:" + field, "7:" + field},
			astDiffers: "the AST engine loses the taint through fmt.Sprintf into a variable",
		},
		{
			name: "a whole struct passed to a non-wrapper call is not logged",
			body: `func name(u User) string { return u.Name }

func f(u User) {
	slog.Info("m", "n", name(u))
	slog.Info("m", "n", strings.Repeat(u.Name, 2))
}
`,
			want: nil,
		},
		{
			name: "methods and closures are analyzed",
			body: `func (svc) run(u User) {
	slog.Info("m", "p", u.Password)
}

func (*svc) runPtr(u User) {
	slog.Info("m", "p", u.Password)
}

func f(u User) {
	g := func() { slog.Info("m", "p", u.Password) }
	g()
}
`,
			want: []string{"10:" + field, "2:" + field, "6:" + field},
		},
		{
			name:       "reassignment clears the value (flow-sensitive)",
			astDiffers: "the AST engine is flow-insensitive and still reports the variable",
			body: `func f(u User) {
	p := u.Password
	p = "redacted"
	slog.Info("m", "p", p)
}
`,
			want: nil,
		},
		{
			name: "attributes bound with logger.With",
			body: `func f(u User, l *slog.Logger) {
	l.With("u", u).Info("m")
}
`,
			want:       []string{"2:" + whole},
			astDiffers: "the AST engine does not inspect the receiver of a log call",
		},
		{
			name: "configured logging targets",
			body: `func f(u User) {
	l := mylog.New()
	l.Info("m", "p", u.Password)
	l.Info("m", mylog.Field("u", u))
}
`,
			cfg:  myLogConfig,
			want: []string{"3:" + field, "4:" + whole},
		},
		{
			name: "configured targets are ignored without a config",
			body: `func f(u User) {
	l := mylog.New()
	l.Info("m", "p", u.Password)
}
`,
			want: nil,
		},
		{
			name: "same-package sensitive return",
			body: `func pw(u User) string { return u.Password }

func f(u User) {
	_ = pw(u)
	slog.Info("m", "p", pw(u))
}
`,
			want: []string{"5:" + call},
		},
		{
			name: "generic functions (stdlib and own)",
			body: `func id[T any](v T) T { return v }

func f(u User) {
	pw := cmp.Or(u.Password, "x")
	slog.Info("m", "p", pw)
	slog.Info("m", "p", id(u.Password))
}
`,
			want:       []string{"5:" + variable, "6:" + call},
			astDiffers: "the AST engine tracks no data flow through generic functions (cmp.Or) and does not know id returns its argument",
		},
		{
			name: "generic cross-package sink",
			body: `func f(u User) {
	secret.LogGeneric(u.Password)
}
`,
			// The callee's own log line fires too, as in the AST engine: one
			// finding tells the library author, the other the caller.
			want: []string{"2:" + sink, "secret.go:5:" + variable},
		},
		{
			name: "one finding per log call when sources differ",
			body: `func helper(s string) { slog.Info("m", "s", s) }

func f(u User, a secret.Account) {
	helper(u.Password)
	helper(secret.Token(a))
}
`,
			want: []string{"1:" + variable},
		},
		{
			name: "a configured package's own bodies are analyzed, not assumed to wrap",
			body: `func f(u User) {
	r := mylog.Redact(u.Password)
	slog.Info("m", "r", r)
}
`,
			cfg:  myLogConfig,
			want: nil,
		},
		{
			// The loops make Phis that refer to themselves (s = s[1:],
			// l = l.With(...)); tracing them back to the parameter used to
			// recurse without end and crash with a stack overflow.
			name: "a parameter reassigned in a loop before it reaches a sink",
			body: `func trim(s string) {
	for len(s) > 3 {
		s = s[1:]
	}
	secret.LogIt(s)
}

func logWith(l *slog.Logger, n int) {
	for i := 0; i < n; i++ {
		l = l.With("i", i)
	}
	l.Info("m")
}

func f(u User, l *slog.Logger) {
	trim(u.Password)
	logWith(l, 3)
}
`,
			want: []string{"5:" + sink, "secret.go:9:" + variable},
		},
		{
			name: "a value held in an interface variable",
			body: `func f(u User) {
	var data interface{} = u.Password
	slog.Info("m", "p", data)
}
`,
			want:       []string{"3:" + variable},
			astDiffers: "the AST engine does not track a value through an interface-typed variable",
		},
		{
			name: "a nested call whose result the data flow proves clean",
			body: `func redact(s string) string { return "***" }

func f(u User) {
	slog.Info("m", "p", redact(u.Password))
	slog.Info("m", "n", len(strings.ToUpper(u.Password)))
	slog.Info("m", "p", strings.ToUpper(u.Password))
}
`,
			want:       []string{"6:" + field},
			astDiffers: "the AST engine reports a sensitive field inside any nested call; SSA sees that redact and len return clean values",
		},
		{
			name: "a multi-value result spread into a log call",
			body: `func two(u User) (string, string) { return u.Name, u.Password }

func f(u User) {
	fmt.Println(two(u))
}
`,
			want:       []string{"4:" + field},
			astDiffers: "the AST engine does not track multi-value results spread into a call",
		},
		{
			name: "a multi-value result spread into a cross-package sink",
			body: `func two(u User) (string, string) { return u.Name, u.Password }

func f(u User) {
	secret.LogTwo(two(u))
}
`,
			want:       []string{"4:" + sink, "secret.go:7:" + variable},
			astDiffers: "the AST engine does not track multi-value results spread into a call",
		},
		{
			name: "cross-package return is reported once, only when logged",
			body: `func f(a secret.Account) {
	_ = secret.Token(a)
	t := secret.Token(a)
	slog.Info("m", "t", t)
	slog.Info("m", "t", secret.Token(a))
}
`,
			// A variable holding the value is LH0001, as in the AST engine.
			want: []string{"4:" + variable, "5:" + retPkg},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ssaGot, astGot := analyzeSnippet(t, tt.body, tt.cfg)
			want := slices.Clone(tt.want)
			slices.Sort(want)
			if got := keys(ssaGot); !slices.Equal(got, want) {
				t.Errorf("SSA findings (line:rule) = %v, want %v", got, want)
			}
			// Parity with the AST engine: same line, column and rule, unless
			// the case documents why SSA is right to differ.
			s, a := sortedStrings(ssaGot), sortedStrings(astGot)
			if tt.astDiffers == "" && !slices.Equal(s, a) {
				t.Errorf("SSA and AST differ:\n  SSA %v\n  AST %v", s, a)
			}
			if tt.astDiffers != "" && slices.Equal(s, a) {
				t.Errorf("astDiffers is set (%s) but the engines now agree: %v; drop it", tt.astDiffers, s)
			}
		})
	}
}

// TestSSAFindingsDeterministic guards the fixed function order: the same
// program must give the same findings in the same order on every run (the
// CLI prints --ssa findings in this order).
func TestSSAFindingsDeterministic(t *testing.T) {
	body := `func (svc) a(u User) { slog.Info("m", "p", u.Password) }
func (svc) b(u User) { slog.Info("m", "u", u) }
func c(u User) {
	f := func() { fmt.Println(u.Password) }
	f()
}
func d(u User) { log.Println(u.Password) }
`
	first, _ := analyzeSnippet(t, body, nil)
	if len(first) != 4 {
		t.Fatalf("expected 4 findings, got %v", first)
	}
	for i := 0; i < 5; i++ {
		if got, _ := analyzeSnippet(t, body, nil); !slices.Equal(got, first) {
			t.Fatalf("run %d: findings %v, first run %v", i, got, first)
		}
	}
}
