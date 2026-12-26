package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseArgs(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode string // "" means success
		want     *options
	}{
		{"defaults", []string{"./..."}, "", &options{format: formatText, engine: engineSSA, patterns: []string{"./..."}}},
		{"interspersed flags", []string{"./a/...", "--engine=ast", "./b", "--format=json"}, "",
			&options{format: formatJSON, engine: engineAST, patterns: []string{"./a/...", "./b"}}},
		{"separate value", []string{"--format", "sarif", "--config", "c.yaml", "--engine", "ast", "./..."}, "",
			&options{format: formatSARIF, configPath: "c.yaml", engine: engineAST, patterns: []string{"./..."}}},
		{"double dash", []string{"--engine=ast", "--", "--weird"}, "",
			&options{format: formatText, engine: engineAST, patterns: []string{"--weird"}}},
		{"--ssa is --engine=ssa", []string{"--ssa", "./..."}, "",
			&options{format: formatText, engine: engineSSA, patterns: []string{"./..."}}},
		{"--ssa with --engine=ssa", []string{"--ssa", "--engine=ssa", "./..."}, "",
			&options{format: formatText, engine: engineSSA, patterns: []string{"./..."}}},
		{"single-package runs the ast engine", []string{"--single-package", "./..."}, "",
			&options{format: formatText, engine: engineAST, singlePackage: true, patterns: []string{"./..."}}},
		{"single-package with --engine=ast", []string{"--single-package", "--engine=ast", "./..."}, "",
			&options{format: formatText, engine: engineAST, singlePackage: true, patterns: []string{"./..."}}},
		{"help", []string{"--help"}, "", &options{format: formatText, engine: engineSSA, help: true}},
		{"version without patterns", []string{"--version"}, "", &options{format: formatText, engine: engineSSA, version: true}},
		{"unknown flag", []string{"--bogus", "./..."}, codeUsage, nil},
		{"unknown format", []string{"--format=xml", "./..."}, codeUsage, nil},
		{"unknown engine", []string{"--engine=sas", "./..."}, codeUsage, nil},
		{"empty engine", []string{"--engine=", "./..."}, codeUsage, nil},
		{"no patterns", []string{"--engine=ast"}, codeUsage, nil},
		{"ssa with engine ast", []string{"--ssa", "--engine=ast", "./..."}, codeUsage, nil},
		{"ssa with single-package", []string{"--ssa", "--single-package", "./..."}, codeUsage, nil},
		{"engine ssa with single-package", []string{"--engine=ssa", "--single-package", "./..."}, codeUsage, nil},
		{"json with single-package", []string{"--format=json", "--single-package", "./..."}, codeUsage, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseArgs(tt.args)
			if tt.wantCode != "" {
				if err == nil || err.Code != tt.wantCode {
					t.Fatalf("parseArgs(%q) error = %v, want code %q", tt.args, err, tt.wantCode)
				}
				if err.ExitCode != exitUsage {
					t.Errorf("exit code = %d, want %d", err.ExitCode, exitUsage)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseArgs(%q) unexpected error: %v", tt.args, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseArgs(%q) = %+v, want %+v", tt.args, got, tt.want)
			}
		})
	}
}

// jsonLines parses stderr in JSON mode, failing on any non-JSON line.
func jsonLines(t *testing.T, b []byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		var v map[string]any
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatalf("stderr line is not JSON: %q", sc.Text())
		}
		if _, ok := v["type"]; !ok {
			t.Fatalf("JSON line without type: %q", sc.Text())
		}
		out = append(out, v)
	}
	return out
}

func TestRunUsageErrorJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--format=json", "--bogus", "./..."}, &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("exit = %d, want %d", code, exitUsage)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout should be empty on error, got %q", stdout.String())
	}
	lines := jsonLines(t, stderr.Bytes())
	last := lines[len(lines)-1]
	if last["type"] != "error" || last["code"] != codeUsage || last["exit_code"] != float64(exitUsage) {
		t.Errorf("last line = %v, want usage_error/2", last)
	}
}

func TestRunConfigError(t *testing.T) {
	t.Chdir(t.TempDir())
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--config=missing.yaml", "./..."}, &stdout, &stderr)
	if code != exitConfig {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitConfig, stderr.String())
	}
	if !strings.Contains(stderr.String(), "hint:") {
		t.Errorf("text error should include a hint, got %q", stderr.String())
	}
}

func chdirTestdata(t *testing.T) {
	t.Helper()
	dir, err := filepath.Abs("../../testdata/crosspkgflow")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
}

func TestRunFindingsJSON(t *testing.T) {
	chdirTestdata(t)
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--format=json", "./..."}, &stdout, &stderr)
	if code != exitFindings {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitFindings, stderr.String())
	}

	var res jsonResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("stdout is not a JSON document: %v\n%s", err, stdout.String())
	}
	if len(res.Findings) == 0 {
		t.Fatal("expected findings")
	}
	for _, f := range res.Findings {
		if !strings.HasPrefix(f.RuleID, "LH") || f.File == "" || f.Line == 0 {
			t.Errorf("incomplete finding: %+v", f)
		}
	}

	lines := jsonLines(t, stderr.Bytes())
	var nextCmds []string
	for _, l := range lines {
		if l["type"] == "next_command" {
			nextCmds = append(nextCmds, l["command"].(string))
		}
	}
	if len(nextCmds) == 0 {
		t.Error("expected next_command lines")
	}
	for _, c := range nextCmds {
		if strings.Contains(c, "//noleak:LH") {
			t.Errorf("next commands must not embed a concrete suppression: %q", c)
		}
		if !strings.Contains(c, "./...") {
			t.Errorf("next command should carry over the patterns: %q", c)
		}
	}
	last := lines[len(lines)-1]
	if last["type"] != "error" || last["code"] != codeFindings || last["exit_code"] != float64(exitFindings) {
		t.Errorf("last line = %v, want findings/3", last)
	}
}

func TestRunNoFindings(t *testing.T) {
	chdirTestdata(t)
	var stdout, stderr bytes.Buffer
	// The secret package alone only logs its own parameters; nothing sensitive
	// flows into it without the app package.
	code := run(context.Background(), []string{"./secret/..."}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitOK, stderr.String())
	}
	if strings.Contains(stderr.String(), "Next:") {
		t.Errorf("no next commands expected on a clean run, got %q", stderr.String())
	}
}

func TestShellQuote(t *testing.T) {
	tests := map[string]string{
		"./...":           "./...",
		"--config=a.yaml": "--config=a.yaml",
		"my dir/...":      "'my dir/...'",
		"it's":            `'it'\''s'`,
		"$(rm -rf /)":     "'$(rm -rf /)'",
	}
	for in, want := range tests {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSanitize(t *testing.T) {
	if got := sanitize("ok \x1b[31mred\n"); got != `ok \x1b[31mred\n` {
		t.Errorf("sanitize = %q", got)
	}
	if got := sanitize("plain"); got != "plain" {
		t.Errorf("sanitize changed plain text: %q", got)
	}
}

func TestIsToolchainSkew(t *testing.T) {
	for _, tt := range []struct {
		msg  string
		want bool
	}{
		// Captured from a go1.26.0 build run under go1.27.4.
		{"package requires newer Go version go1.27 (application built with go1.26)", true},
		{"file requires newer Go version go1.28 (application built with go1.27)", true},
		{"cannot use 1 (untyped int constant) as string value in return statement", false},
		{"This application uses version go1.26 of the source-processing packages but runs version go1.27 of 'go list'.", false},
	} {
		if got := isToolchainSkew(tt.msg); got != tt.want {
			t.Errorf("isToolchainSkew(%q) = %v, want %v", tt.msg, got, tt.want)
		}
	}
}
