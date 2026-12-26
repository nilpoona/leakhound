package ssa_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/nilpoona/leakhound/config"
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

// analyzeSnippet builds a module whose main package is coveragePrelude +
// body, runs the SSA analyzer and returns "line:rule" pairs in the
// analyzer's output order, with line numbers counted from the first line of
// body (1-based). Findings in the helper packages are "file:line:rule".
func analyzeSnippet(t *testing.T, body string, cfg *config.Config) []string {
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
	prog, ssaPkgs := ssautil.AllPackages(pkgs, 0)
	for _, p := range prog.AllPackages() {
		p.Build()
	}
	a := leakhoundssa.NewSSAAnalyzer(prog, pkgs[0].Fset)
	a.SetConfig(cfg)
	// Like the CLI: analyze the module's packages, not the standard library
	// that ssautil.AllPackages builds alongside them.
	a.SetTargetPackages(ssaPkgs)
	a.Analyze()

	var got []string
	for _, f := range a.GetFindings() {
		pos := pkgs[0].Fset.Position(f.Pos)
		if base := filepath.Base(pos.Filename); base != "main.go" {
			// A finding in a helper package (file:line:rule, absolute line)
			got = append(got, fmt.Sprintf("%s:%d:%s", base, pos.Line, f.RuleID))
			continue
		}
		got = append(got, fmt.Sprintf("%d:%s", pos.Line-coveragePreludeLines, f.RuleID))
	}
	return got
}

func TestSSACoverage(t *testing.T) {
	const (
		field  = "sensitive-field"
		whole  = "sensitive-struct"
		retPkg = "cross-pkg-sensitive-return"
		sink   = "cross-pkg-sensitive-sink"
	)
	tests := []struct {
		name string
		body string
		cfg  *config.Config
		want []string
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
			want: []string{"3:" + field, "4:" + field, "5:" + field, "7:" + field},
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
			name: "reassignment clears the value (flow-sensitive)",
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
			want: []string{"2:" + whole},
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
			want: []string{"5:" + field},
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
			want: []string{"5:" + field, "6:" + field},
		},
		{
			name: "generic cross-package sink",
			body: `func f(u User) {
	secret.LogGeneric(u.Password)
}
`,
			// The callee's own log line fires too, as in the AST engine: one
			// finding tells the library author, the other the caller.
			want: []string{"2:" + sink, "secret.go:5:" + field},
		},
		{
			name: "one finding per log call when sources differ",
			body: `func helper(s string) { slog.Info("m", "s", s) }

func f(u User, a secret.Account) {
	helper(u.Password)
	helper(secret.Token(a))
}
`,
			want: []string{"1:" + field},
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
			name: "cross-package return is reported once, only when logged",
			body: `func f(a secret.Account) {
	_ = secret.Token(a)
	t := secret.Token(a)
	slog.Info("m", "t", t)
	slog.Info("m", "t", secret.Token(a))
}
`,
			want: []string{"4:" + retPkg, "5:" + retPkg},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := analyzeSnippet(t, tt.body, tt.cfg)
			slices.Sort(got)
			want := slices.Clone(tt.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("findings (line:rule) = %v, want %v", got, want)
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
	first := analyzeSnippet(t, body, nil)
	if len(first) != 4 {
		t.Fatalf("expected 4 findings, got %v", first)
	}
	for i := 0; i < 5; i++ {
		if got := analyzeSnippet(t, body, nil); !slices.Equal(got, first) {
			t.Fatalf("run %d: findings %v, first run %v", i, got, first)
		}
	}
}
