package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The tests in this file run against small throwaway modules so each one has
// a deterministic number of findings.

const leakySource = `package app

import "log/slog"

type User struct {
	Name     string
	Password string ` + "`sensitive:\"true\"`" + `
}

func Leak(u User) {
	slog.Info("login", "pw", u.Password)%s
}
`

const brokenSource = `package broken

func Broken() int { return "not an int" }
`

// writeModule creates a module in a temp dir, chdirs into it and returns it.
func writeModule(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	files["go.mod"] = "module example.com/clitest\n\ngo 1.22\n"
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	return dir
}

func leakyModule(t *testing.T, suffix string, extra map[string]string) {
	t.Helper()
	files := map[string]string{"app/app.go": strings.Replace(leakySource, "%s", suffix, 1)}
	for k, v := range extra {
		files[k] = v
	}
	writeModule(t, files)
}

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func lastLine(t *testing.T, stderr string) map[string]any {
	t.Helper()
	lines := jsonLines(t, []byte(stderr))
	if len(lines) == 0 {
		t.Fatal("no JSON lines on stderr")
	}
	return lines[len(lines)-1]
}

func assertError(t *testing.T, line map[string]any, code string, exit int) {
	t.Helper()
	if line["type"] != "error" || line["code"] != code || line["exit_code"] != float64(exit) {
		t.Errorf("last line = %v, want error %s/%d", line, code, exit)
	}
	if line["message"] == "" || line["message"] == nil {
		t.Errorf("error line without message: %v", line)
	}
}

// --- 1. load_error ---------------------------------------------------------

func TestRunLoadErrorTakesPrecedenceOverFindings(t *testing.T) {
	leakyModule(t, "", map[string]string{"broken/broken.go": brokenSource})

	code, stdout, stderr := runCLI(t, "--format=json", "./...")
	if code != exitLoad {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitLoad, stderr)
	}

	// Findings from the packages that did load are still reported.
	var res jsonResult
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Errorf("findings = %d, want 1", len(res.Findings))
	}

	var warnings int
	for _, l := range jsonLines(t, []byte(stderr)) {
		if l["type"] == "warning" && l["code"] == "package_load_error" {
			warnings++
		}
	}
	if warnings == 0 {
		t.Error("expected a package_load_error warning line")
	}
	assertError(t, lastLine(t, stderr), codeLoad, exitLoad)
}

// TestRunBrokenDependency: the root package has no errors of its own but
// imports one that does not type-check. go/packages reports the error only on
// the dependency, and the SSA engine cannot build the root (it is marked
// ill-typed). Either way the run must not look clean: load_error, with every
// skipped package named.
func TestRunBrokenDependency(t *testing.T) {
	writeModule(t, map[string]string{
		"broken/broken.go": brokenSource,
		"app/app.go": `package app

import (
	"log/slog"

	"example.com/clitest/broken"
)

type User struct {
	Password string ` + "`sensitive:\"true\"`" + `
}

func Run(u User) {
	_ = broken.Broken()
	slog.Info("m", "p", u.Password)
}
`,
	})

	for _, tt := range []struct {
		engine      string
		findings    int
		notAnalyzed []string
	}{
		// The AST engine still analyzes app with partial type information.
		{engineAST, 1, nil},
		{engineSSA, 0, []string{"example.com/clitest/app", "example.com/clitest/broken"}},
	} {
		code, stdout, stderr := runCLI(t, "--format=json", "--engine="+tt.engine, "./app")
		if code != exitLoad {
			t.Errorf("%s: exit = %d, want %d; stderr=%s", tt.engine, code, exitLoad, stderr)
			continue
		}
		var res jsonResult
		if err := json.Unmarshal([]byte(stdout), &res); err != nil {
			t.Fatalf("%s: stdout is not JSON: %v", tt.engine, err)
		}
		if len(res.Findings) != tt.findings {
			t.Errorf("%s: findings = %d, want %d", tt.engine, len(res.Findings), tt.findings)
		}
		var loadErrors int
		var notAnalyzed []string
		for _, l := range jsonLines(t, []byte(stderr)) {
			if l["type"] != "warning" {
				continue
			}
			switch l["code"] {
			case "package_load_error":
				loadErrors++
			case "package_not_analyzed":
				msg, _ := l["message"].(string)
				notAnalyzed = append(notAnalyzed, strings.Fields(msg)[0])
			}
		}
		if loadErrors == 0 {
			t.Errorf("%s: expected a package_load_error warning for the dependency", tt.engine)
		}
		if !slices.Equal(notAnalyzed, tt.notAnalyzed) {
			t.Errorf("%s: package_not_analyzed = %v, want %v", tt.engine, notAnalyzed, tt.notAnalyzed)
		}
		assertError(t, lastLine(t, stderr), codeLoad, exitLoad)
	}
}

func TestRunLoadErrorText(t *testing.T) {
	writeModule(t, map[string]string{"broken/broken.go": brokenSource})

	code, _, stderr := runCLI(t, "./...")
	if code != exitLoad {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitLoad, stderr)
	}
	for _, want := range []string{"warning: ", "error: ", "hint: ", "go build ./..."} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
}

func TestRunPatternMatchesNothing(t *testing.T) {
	leakyModule(t, "", nil)

	code, _, stderr := runCLI(t, "--format=json", "./nonexistent/...")
	if code != exitLoad {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitLoad, stderr)
	}
	assertError(t, lastLine(t, stderr), codeLoad, exitLoad)
}

// --- 2. panic recovery -----------------------------------------------------

func stubAnalyze(t *testing.T, f func(context.Context, *options, io.Writer, emitter) int) {
	t.Helper()
	orig := analyzeFunc
	analyzeFunc = f
	t.Cleanup(func() { analyzeFunc = orig })
}

func TestRunPanicIsInternalError(t *testing.T) {
	stubAnalyze(t, func(context.Context, *options, io.Writer, emitter) int { panic("boom") })

	code, _, stderr := runCLI(t, "--format=json", "./...")
	if code != exitInternal {
		t.Fatalf("exit = %d, want %d (a raw panic would exit 2 and look like usage_error)", code, exitInternal)
	}
	last := lastLine(t, stderr)
	assertError(t, last, codeInternal, exitInternal)
	if !strings.Contains(last["message"].(string), "boom") {
		t.Errorf("message should carry the panic value: %v", last)
	}
	if last["hint"] == nil {
		t.Error("internal error should carry a hint")
	}
}

// --- 3. text output --------------------------------------------------------

func TestRunTextFindings(t *testing.T) {
	leakyModule(t, "", nil)

	code, stdout, stderr := runCLI(t, "./...")
	if code != exitFindings {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitFindings, stderr)
	}
	// Findings are the primary output: stdout holds exactly the finding
	// lines, and nothing else (clig.dev: primary output to stdout).
	findingRE := regexp.MustCompile(`^\./app/app\.go:11:\d+: .+ \[LH0004\]\n$`)
	if !findingRE.MatchString(stdout) {
		t.Errorf("stdout should be exactly one path:line:col: message [RULE_ID] line, got %q", stdout)
	}
	if strings.Contains(stderr, "[LH0004]") {
		t.Errorf("finding lines must not be duplicated on stderr:\n%s", stderr)
	}
	for _, want := range []string{
		"1 finding(s) in 1 package(s).",
		"//noleak:<RULE_ID>",
		"\nNext:\n",
		"    leakhound --format=sarif ./... > leakhound.sarif\n",
		"    leakhound ./...\n",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
	// The findings are already listed; a trailing "error:" would be noise.
	if strings.Contains(stderr, "error: ") {
		t.Errorf("text mode should not print an error line for findings:\n%s", stderr)
	}
	if regexp.MustCompile(`//noleak:LH\d`).MatchString(stderr) {
		t.Errorf("suggestions must not embed a concrete rule ID:\n%s", stderr)
	}
}

// --- 4. suppression --------------------------------------------------------

func TestRunAllSuppressedInline(t *testing.T) {
	leakyModule(t, " //noleak:LH0004", nil)

	code, stdout, stderr := runCLI(t, "./...")
	if code != exitOK {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitOK, stderr)
	}
	if stdout != "" || strings.Contains(stderr, "[LH0004]") {
		t.Errorf("suppressed finding must not be printed in text mode: stdout=%q\n%s", stdout, stderr)
	}
	if !strings.Contains(stderr, "0 finding(s) in 1 package(s) (1 suppressed).") {
		t.Errorf("summary should count the suppressed finding:\n%s", stderr)
	}
	if strings.Contains(stderr, "Next:") {
		t.Errorf("no next commands expected when nothing is reported:\n%s", stderr)
	}

	code, stdout, stderr = runCLI(t, "--format=json", "./...")
	if code != exitOK {
		t.Fatalf("json exit = %d, want %d; stderr=%s", code, exitOK, stderr)
	}
	var res jsonResult
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || !res.Findings[0].Suppressed || res.Findings[0].SuppressionKind != "inSource" {
		t.Errorf("JSON should keep the suppressed finding flagged inSource: %+v", res.Findings)
	}
	note := jsonLines(t, []byte(stderr))[0]
	if note["type"] != "note" || note["findings"] != float64(0) || note["suppressed"] != float64(1) {
		t.Errorf("summary note = %v, want findings=0 suppressed=1", note)
	}
	for _, l := range jsonLines(t, []byte(stderr)) {
		if l["type"] == "error" {
			t.Errorf("no error line expected on success: %v", l)
		}
	}
}

func TestRunSuppressedByConfig(t *testing.T) {
	leakyModule(t, "", map[string]string{"lh.yaml": "suppress:\n  rules:\n    - LH0004\n"})

	code, stdout, stderr := runCLI(t, "--format=json", "--config=lh.yaml", "./...")
	if code != exitOK {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitOK, stderr)
	}
	var res jsonResult
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].SuppressionKind != "external" {
		t.Errorf("config suppression should be flagged external: %+v", res.Findings)
	}
}

func TestRunInvalidConfigJSON(t *testing.T) {
	leakyModule(t, "", map[string]string{"lh.yaml": "suppress:\n  rules:\n    - LH9999\n"})

	code, stdout, stderr := runCLI(t, "--format=json", "--config=lh.yaml", "./...")
	if code != exitConfig {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitConfig, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout should be empty on error, got %q", stdout)
	}
	assertError(t, lastLine(t, stderr), codeConfig, exitConfig)
}

// --- 5. SARIF --------------------------------------------------------------

func TestRunSARIF(t *testing.T) {
	leakyModule(t, "", nil)

	code, stdout, stderr := runCLI(t, "--format=sarif", "./...")
	if code != exitFindings {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitFindings, stderr)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("stdout is not SARIF JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 || doc.Runs[0].Results[0].RuleID != "LH0004" {
		t.Errorf("unexpected SARIF document: %+v", doc)
	}
	if strings.Contains(stderr, "> leakhound.sarif") {
		t.Errorf("should not suggest saving SARIF when already producing SARIF:\n%s", stderr)
	}
	if !strings.Contains(stderr, "    leakhound --format=sarif ./...\n") {
		t.Errorf("re-run suggestion should keep --format=sarif:\n%s", stderr)
	}
}

// --- 6. help / version -----------------------------------------------------

func TestRunHelpAndVersion(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"--ssa", "--help", "./..."}} {
		code, stdout, stderr := runCLI(t, args...)
		if code != exitOK || !strings.Contains(stdout, "Exit codes") || stderr != "" {
			t.Errorf("%v: exit=%d stdout has help=%v stderr=%q", args, code, strings.Contains(stdout, "Exit codes"), stderr)
		}
	}

	code, stdout, _ := runCLI(t, "--version")
	if code != exitOK || !regexp.MustCompile(`^leakhound \S+\n$`).MatchString(stdout) {
		t.Errorf("--version: exit=%d stdout=%q", code, stdout)
	}

	code, stdout, _ = runCLI(t, "--format=json", "--version")
	var v map[string]string
	if code != exitOK || json.Unmarshal([]byte(stdout), &v) != nil || v["version"] == "" {
		t.Errorf("--format=json --version: exit=%d stdout=%q", code, stdout)
	}
}

// --- 7. suggested command construction ------------------------------------

func TestOptionsCommand(t *testing.T) {
	o := &options{configPath: "my dir/lh.yaml", engine: engineAST, patterns: []string{"./a/...", "b c"}}

	if got, want := o.command(formatSARIF), `leakhound --format=sarif '--config=my dir/lh.yaml' --engine=ast ./a/... 'b c'`; got != want {
		t.Errorf("command(sarif) = %q, want %q", got, want)
	}
	if got, want := o.command(formatText), `leakhound '--config=my dir/lh.yaml' --engine=ast ./a/... 'b c'`; got != want {
		t.Errorf("command(text) = %q, want %q", got, want)
	}
	// The default engine is not spelled out.
	o.engine = engineSSA
	if got, want := o.command(formatText), `leakhound '--config=my dir/lh.yaml' ./a/... 'b c'`; got != want {
		t.Errorf("command(text) with the default engine = %q, want %q", got, want)
	}
}

// Usage errors raised before options exist still honour --format json.
func TestRunEarlyUsageErrorSeparateFormatValue(t *testing.T) {
	code, _, stderr := runCLI(t, "--format", "json", "--bogus")
	if code != exitUsage {
		t.Fatalf("exit = %d, want %d", code, exitUsage)
	}
	assertError(t, lastLine(t, stderr), codeUsage, exitUsage)
}

// --- 8. interruption -------------------------------------------------------

func TestRunInterrupted(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	// Never finishes on its own, so only cancellation can end run.
	stubAnalyze(t, func(context.Context, *options, io.Writer, emitter) int {
		<-release
		return exitOK
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stdout, stderr bytes.Buffer
	code := run(ctx, []string{"--format=json", "./..."}, &stdout, &stderr)
	if code != exitInterrupted {
		t.Fatalf("exit = %d, want %d", code, exitInterrupted)
	}
	assertError(t, lastLine(t, stderr.String()), codeInterrupted, exitInterrupted)
}

// When the analysis itself notices cancellation it returns exitInterrupted
// without writing anything; run must turn that into exactly one
// "interrupted" error line and exit 130.
func TestRunAnalysisReportsInterrupt(t *testing.T) {
	stubAnalyze(t, func(context.Context, *options, io.Writer, emitter) int { return exitInterrupted })

	code, stdout, stderr := runCLI(t, "--format=json", "./...")
	if code != exitInterrupted {
		t.Fatalf("exit = %d, want %d", code, exitInterrupted)
	}
	lines := jsonLines(t, []byte(stderr))
	if len(lines) != 1 {
		t.Fatalf("want exactly one stderr line, got %v", lines)
	}
	assertError(t, lines[0], codeInterrupted, exitInterrupted)
	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
}

// Output from an analysis goroutine that outlives run must not appear after
// the "interrupted" line.
func TestRunInterruptedDropsLateOutput(t *testing.T) {
	release, finished := make(chan struct{}), make(chan struct{})
	stubAnalyze(t, func(_ context.Context, _ *options, stdout io.Writer, em emitter) int {
		defer close(finished)
		<-release
		em.error(&cliError{Code: codeLoad, ExitCode: exitLoad, Message: "late"})
		io.WriteString(stdout, "late")
		return exitLoad
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stdout, stderr bytes.Buffer
	code := run(ctx, []string{"--format=json", "./..."}, &stdout, &stderr)
	close(release)
	<-finished

	if code != exitInterrupted {
		t.Fatalf("exit = %d, want %d", code, exitInterrupted)
	}
	lines := jsonLines(t, stderr.Bytes())
	if len(lines) != 1 {
		t.Fatalf("stderr should hold only the interrupted line, got %v", lines)
	}
	assertError(t, lines[0], codeInterrupted, exitInterrupted)
	if stdout.Len() != 0 {
		t.Errorf("late stdout leaked: %q", stdout.String())
	}
}

// The real analysis reports cancellation as an interrupt, not load_error,
// and leaves the error line to run.
func TestAnalyzeCancelledIsNotLoadError(t *testing.T) {
	leakyModule(t, "", nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	opts, perr := parseArgs([]string{"--format=json", "./..."})
	if perr != nil {
		t.Fatal(perr)
	}
	var stdout, stderr bytes.Buffer
	if code := analyze(ctx, opts, &stdout, newEmitter(formatJSON, &stderr, false)); code != exitInterrupted {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitInterrupted, stderr.String())
	}
	if stderr.Len() != 0 || stdout.Len() != 0 {
		t.Errorf("analyze should write nothing on cancellation; stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}
