package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

// clig.dev-derived behaviours: suggestions, concise usage, progress,
// explicit config, support links.

func TestSuggest(t *testing.T) {
	tests := []struct{ in, want string }{
		{"fromat", "format"},
		{"FORMAT2", "format"},
		{"single-pakage", "single-package"},
		{"sa", "ssa"},
		{"format", ""}, // exact match is not a typo
		{"xyz", ""},    // too far from everything
	}
	for _, tt := range tests {
		if got := suggest(tt.in, knownFlags); got != tt.want {
			t.Errorf("suggest(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
	if got := suggest("jsno", []string{formatText, formatJSON, formatSARIF}); got != formatJSON {
		t.Errorf("suggest(jsno) = %q, want json", got)
	}
}

func TestEditDistance(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want int
	}{{"", "", 0}, {"abc", "", 3}, {"kitten", "sitting", 3}, {"ssa", "ssa", 0}} {
		if got := editDistance(tt.a, tt.b); got != tt.want {
			t.Errorf("editDistance(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestUnknownFlagSuggestsButDoesNotRun(t *testing.T) {
	stubAnalyze(t, func(context.Context, *options, io.Writer, emitter) int {
		t.Error("a misspelled flag must not run the analysis")
		return exitOK
	})
	code, _, stderr := runCLI(t, "--fromat=json", "./...")
	if code != exitUsage {
		t.Fatalf("exit = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(stderr, "Did you mean --format?") {
		t.Errorf("missing suggestion:\n%s", stderr)
	}

	code, _, stderr = runCLI(t, "--format=jsno", "./...")
	if code != exitUsage || !strings.Contains(stderr, "Did you mean --format=json?") {
		t.Errorf("format typo: exit=%d stderr=%s", code, stderr)
	}

	if e := flagError(errors.New("flag provided but not defined: -zzzzzz")); strings.Contains(e.Hint, "Did you mean") {
		t.Errorf("no suggestion expected for an unrelated flag: %q", e.Hint)
	}
}

func TestNoPatternsShowsConciseUsage(t *testing.T) {
	code, stdout, stderr := runCLI(t)
	if code != exitUsage {
		t.Fatalf("exit = %d, want %d", code, exitUsage)
	}
	if stdout != "" {
		t.Errorf("usage on error belongs on stderr, got stdout %q", stdout)
	}
	usageAt, errAt := strings.Index(stderr, "Usage: leakhound"), strings.Index(stderr, "error: no package patterns")
	if usageAt < 0 || errAt < 0 || usageAt > errAt {
		t.Errorf("want concise usage followed by the error (most important last):\n%s", stderr)
	}

	// JSON mode keeps stderr pure JSON Lines: no usage prose.
	code, _, stderr = runCLI(t, "--format=json")
	if code != exitUsage {
		t.Fatalf("json exit = %d, want %d", code, exitUsage)
	}
	assertError(t, lastLine(t, stderr), codeUsage, exitUsage) // fails if any line is not JSON
}

func TestProgressOnlyOnTerminal(t *testing.T) {
	var buf bytes.Buffer
	newEmitter(formatText, &buf, true).progress("Loading packages...")
	if buf.String() != "Loading packages...\n" {
		t.Errorf("tty progress = %q", buf.String())
	}

	buf.Reset()
	newEmitter(formatText, &buf, false).progress("Loading packages...")
	newEmitter(formatJSON, &buf, true).progress("Loading packages...")
	if buf.Len() != 0 {
		t.Errorf("progress must be dropped for non-terminals and JSON mode, got %q", buf.String())
	}

	if isTerminal(&buf) {
		t.Error("a buffer is not a terminal")
	}
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isTerminal(f) {
		t.Error("a regular file is not a terminal")
	}

	// End to end: run with a non-terminal stderr prints no progress.
	leakyModule(t, "", nil)
	_, _, stderr := runCLI(t, "./...")
	if strings.Contains(stderr, "Loading packages") {
		t.Errorf("progress leaked into non-terminal output:\n%s", stderr)
	}
}

func TestConfigInUseIsAnnounced(t *testing.T) {
	leakyModule(t, " //noleak:LH0004", nil)
	_, _, stderr := runCLI(t, "./...")
	if strings.Contains(stderr, "Using config") {
		t.Errorf("no config file exists, nothing to announce:\n%s", stderr)
	}

	if err := os.WriteFile(".leakhound.yaml", []byte("suppress:\n  rules: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, stderr = runCLI(t, "./...")
	if !strings.Contains(stderr, "Using config .leakhound.yaml\n") {
		t.Errorf("implicitly read default config must be announced:\n%s", stderr)
	}

	_, _, stderr = runCLI(t, "--format=json", "./...")
	var found bool
	for _, l := range jsonLines(t, []byte(stderr)) {
		if l["type"] == "note" && l["config"] == ".leakhound.yaml" {
			found = true
		}
	}
	if !found {
		t.Errorf("JSON mode should emit a note with the config path:\n%s", stderr)
	}
}

func TestSupportLinks(t *testing.T) {
	_, stdout, _ := runCLI(t, "--help")
	for _, want := range []string{docsURL, issuesURL} {
		if !strings.Contains(stdout, want) {
			t.Errorf("--help missing %s", want)
		}
	}

	stubAnalyze(t, func(context.Context, *options, io.Writer, emitter) int { panic("boom") })
	_, _, stderr := runCLI(t, "./...")
	if !strings.Contains(stderr, issuesURL) {
		t.Errorf("internal error hint should point at the issue tracker:\n%s", stderr)
	}
}

// analyze must actually emit progress for long steps, in order, before the
// findings. The emitter is forced into terminal mode.
func TestAnalyzeEmitsProgressOnTerminal(t *testing.T) {
	leakyModule(t, "", nil)
	opts, perr := parseArgs([]string{"./..."})
	if perr != nil {
		t.Fatal(perr)
	}
	// One buffer for both streams, as a terminal shows them, so the
	// interleaving order of progress (stderr) and findings (stdout) is visible.
	var both bytes.Buffer
	if code := analyze(context.Background(), opts, &both, newEmitter(formatText, &both, true)); code != exitFindings {
		t.Fatalf("exit = %d, want %d; output=%s", code, exitFindings, both.String())
	}
	out := both.String()
	order := []string{"Loading packages...\n", "Analyzing ", "[LH0004]", "1 finding(s)"}
	last := -1
	for _, want := range order {
		i := strings.Index(out, want)
		if i < 0 {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
		if i < last {
			t.Errorf("%q appears out of order in:\n%s", want, out)
		}
		last = i
	}
}

// /dev/null is a character device, so isTerminal reports true. This is the
// documented, accepted false positive: harmless for output, and the reason
// isTerminal must never gate reading stdin.
func TestIsTerminalDevNullFalsePositive(t *testing.T) {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("no %s: %v", os.DevNull, err)
	}
	defer f.Close()
	if !isTerminal(f) {
		t.Error("isTerminal(/dev/null) = false; if this changed, revisit the comment on isTerminal and CLAUDE.md")
	}
}

func TestExplicitConfigIsAnnounced(t *testing.T) {
	leakyModule(t, " //noleak:LH0004", map[string]string{
		"conf/lh.yaml":  "suppress:\n  rules: []\n",
		"conf/bad.yaml": "suppress:\n  rules:\n    - LH9999\n",
	})

	code, _, stderr := runCLI(t, "--config=conf/lh.yaml", "./...")
	if code != exitOK || !strings.Contains(stderr, "Using config conf/lh.yaml\n") {
		t.Errorf("explicit config should be announced: exit=%d\n%s", code, stderr)
	}

	// An invalid config fails before anything claims to be using it.
	code, _, stderr = runCLI(t, "--config=conf/bad.yaml", "./...")
	if code != exitConfig {
		t.Fatalf("exit = %d, want %d", code, exitConfig)
	}
	if strings.Contains(stderr, "Using config") {
		t.Errorf("invalid config must not be announced as in use:\n%s", stderr)
	}
}

func TestConciseUsageOnlyForMissingPatterns(t *testing.T) {
	for _, args := range [][]string{
		{"--bogus", "./..."},
		{"--format=xml", "./..."},
		{"--ssa", "--single-package", "./..."},
	} {
		code, _, stderr := runCLI(t, args...)
		if code != exitUsage {
			t.Errorf("%v: exit = %d, want %d", args, code, exitUsage)
		}
		if strings.Contains(stderr, "Usage: leakhound") {
			t.Errorf("%v: concise usage should only accompany missing patterns:\n%s", args, stderr)
		}
	}
}
