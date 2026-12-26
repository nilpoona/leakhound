package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestEngineParity runs the SSA engine (the default) and --engine=ast over the
// project's testdata and requires them to report the same findings: same
// file, line, column, rule ID and message. Every difference must be listed,
// with a reason, in testdata/engine_diff.txt; an unlisted difference fails,
// and so does a listed one that no longer occurs.
//
// SSA became the default in v1.5.0 on the condition that it misses nothing
// AST detects (no "ssa-gap" entries) and keeps its rule IDs, so that
// suppressions and SARIF fingerprints carry over. This test keeps it so.
func TestEngineParity(t *testing.T) {
	if testing.Short() {
		t.Skip("analyzes all testdata twice; skipped with -short")
	}
	testdata, err := filepath.Abs("../../testdata")
	if err != nil {
		t.Fatal(err)
	}

	// The analysistest packages under testdata/src use GOPATH layout.
	type target struct {
		name     string
		dir      string // working directory (relative to testdata)
		gopath   bool
		patterns []string
	}
	targets := []target{
		{
			name:   "testdata/src",
			dir:    "src",
			gopath: true,
			patterns: []string{
				"buildconstraint/...", "containers/...", "crosspackage/...", "dataflow/...",
				"flowcases/...", "nestedcall/...", "sensitive/...", "suppression/...",
				"tagcases/...", "transforms/...",
			},
		},
		// customlogger needs its own .leakhound.yaml, found in the working directory
		{name: "customlogger", dir: "src/customlogger", gopath: true, patterns: []string{"."}},
		{name: "crosspkgflow", dir: "crosspkgflow", patterns: []string{"./..."}},
	}

	allowed := readEngineDiff(t, filepath.Join(testdata, "engine_diff.txt"))
	seen := make(map[string]bool)

	for _, tg := range targets {
		t.Run(tg.name, func(t *testing.T) {
			t.Chdir(filepath.Join(testdata, tg.dir))
			if tg.gopath {
				t.Setenv("GO111MODULE", "off")
				t.Setenv("GOPATH", testdata)
				t.Setenv("GOFLAGS", "")
			}
			ast := engineFindings(t, testdata, append([]string{"--engine=ast"}, tg.patterns...))
			ssa := engineFindings(t, testdata, append([]string{"--engine=ssa"}, tg.patterns...))
			if len(ast) == 0 || len(ssa) == 0 {
				t.Fatalf("an engine reported nothing (ast %d, ssa %d); the target is not being analyzed", len(ast), len(ssa))
			}

			for _, side := range []struct {
				name       string
				own, other map[string]string
			}{{"ast", ast, ssa}, {"ssa", ssa, ast}} {
				for key, msg := range side.own {
					otherMsg, inOther := side.other[key]
					if inOther {
						if side.name == "ast" && otherMsg != msg {
							t.Errorf("message differs at %s:\n  ast: %s\n  ssa: %s", key, msg, otherMsg)
						}
						continue
					}
					entry := side.name + " " + key
					seen[entry] = true
					if _, ok := allowed[entry]; !ok {
						t.Errorf("only the %s engine reports %s: %s\n  (if this is intended, add %q with a reason to testdata/engine_diff.txt)",
							side.name, key, msg, entry)
					}
				}
			}
		})
	}

	for entry, line := range allowed {
		if !seen[entry] {
			t.Errorf("testdata/engine_diff.txt:%d lists %q, but the engines no longer differ there; remove the entry", line, entry)
		}
	}
}

// engineFindings runs the CLI with --format=json and returns its findings
// as "file:line:col rule" → message, with file relative to testdata.
func engineFindings(t *testing.T, testdata string, args []string) map[string]string {
	t.Helper()
	code, stdout, stderr := runCLI(t, append([]string{"--format=json"}, args...)...)
	if code != exitFindings && code != exitOK {
		t.Fatalf("leakhound %v: exit %d; stderr=%s", args, code, stderr)
	}
	var result struct {
		Findings []jsonFinding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("leakhound %v: bad JSON: %v", args, err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string)
	for _, f := range result.Findings {
		file := f.File
		if !filepath.IsAbs(file) {
			file = filepath.Join(wd, file)
		}
		if rel, err := filepath.Rel(testdata, file); err == nil {
			file = filepath.ToSlash(rel)
		}
		out[fmt.Sprintf("%s:%d:%d %s", file, f.Line, f.Column, f.RuleID)] = f.Message
	}
	return out
}

// readEngineDiff parses testdata/engine_diff.txt. Each non-comment line is
//
//	<ast|ssa> <file:line:col> <rule> <category>: <reason>
//
// meaning only that engine reports the finding. It returns "side
// file:line:col rule" → line number.
func readEngineDiff(t *testing.T, path string) map[string]int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := make(map[string]int)
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 || !slices.Contains([]string{"ast", "ssa"}, fields[0]) {
			t.Fatalf("%s:%d: want \"<ast|ssa> <file:line:col> <rule> <category>: <reason>\", got %q", path, n, line)
		}
		if category := strings.TrimSuffix(fields[3], ":"); category != "intended" {
			// ssa-gap entries would mean SSA misses what AST detects; the
			// list is kept empty (see .claude/CLAUDE.md, Test Strategy).
			t.Errorf("%s:%d: category %q: only \"intended\" differences are allowed", path, n, category)
		}
		entry := fields[0] + " " + fields[1] + " " + fields[2]
		if prev, dup := out[entry]; dup {
			t.Fatalf("%s:%d: duplicate of line %d", path, n, prev)
		}
		out[entry] = n
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
