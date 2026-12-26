package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// These tests cover the --ssa and --single-package drivers end to end. Both
// broke on Go 1.27 with an outdated golang.org/x/tools (the SSA builder
// panicked; singlechecker failed to load packages) while CI, pinned to the
// go.mod version, stayed green.

func TestRunSSA(t *testing.T) {
	leakyModule(t, "", nil)

	code, stdout, stderr := runCLI(t, "--ssa", "./...")
	if code != exitFindings {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, exitFindings, stderr)
	}
	if !strings.Contains(stdout, "app.go:11:") || !strings.Contains(stdout, "[LH0004]") {
		t.Errorf("SSA mode should report the logged field, got stdout=%q", stdout)
	}
}

// TestRunSSAUsesConfig guards the config wiring into the SSA engine: a
// logging target declared only in .leakhound.yaml must be detected by --ssa,
// as it is by the default engine.
func TestRunSSAUsesConfig(t *testing.T) {
	writeModule(t, map[string]string{
		"mylog/mylog.go": `package mylog

type Logger struct{}

func (l *Logger) Info(msg string, args ...any) {}
`,
		"app/app.go": `package app

import "example.com/clitest/mylog"

type User struct {
	Password string ` + "`sensitive:\"true\"`" + `
}

func Run(l *mylog.Logger, u User) {
	l.Info("m", "p", u.Password)
}
`,
		".leakhound.yaml": `targets:
  - package: "example.com/clitest/mylog"
    methods:
      - receiver: "*Logger"
        names: ["Info"]
`,
	})

	for _, args := range [][]string{{"./..."}, {"--ssa", "./..."}} {
		code, stdout, stderr := runCLI(t, args...)
		if code != exitFindings || !strings.Contains(stdout, "app.go:10:") {
			t.Errorf("%v: exit = %d, stdout = %q, want exit %d with a finding at app.go:10; stderr=%s",
				args, code, stdout, exitFindings, stderr)
		}
	}
}

// buildBinary builds leakhound once per test binary run. --single-package
// hands control to singlechecker.Main, which calls os.Exit, so it can only be
// exercised as a subprocess.
func buildBinary(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the binary; skipped with -short")
	}
	src, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "leakhound")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = src
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func TestSinglePackageMode(t *testing.T) {
	bin := buildBinary(t)
	leakyModule(t, "", nil)

	cmd := exec.Command(bin, "--single-package", "./...")
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()

	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != exitFindings {
		t.Fatalf("want exit %d (go vet style findings), got err=%v\nstderr=%s", exitFindings, err, stderr.String())
	}
	if strings.Contains(stderr.String(), "internal error") {
		t.Errorf("singlechecker failed to load packages:\n%s", stderr.String())
	}
	// singlechecker prints findings to stderr (documented exception).
	if !strings.Contains(stderr.String(), "app.go:11:") || !strings.Contains(stderr.String(), "[LH0004]") {
		t.Errorf("missing finding on stderr:\n%s", stderr.String())
	}
}
