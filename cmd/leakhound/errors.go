package main

import "fmt"

// Exit codes are part of leakhound's machine-readable contract. They are
// grouped by "will re-running without changes succeed?" so that CI jobs and
// AI agents can branch on them without parsing prose:
//
//	0   success, no unsuppressed findings
//	1   internal       unexpected failure              (unknown)
//	2   usage_error    bad flags / arguments           (no, fix the invocation)
//	3   findings       unsuppressed findings reported  (no, fix code or suppress)
//	4   config_error   config file missing / invalid   (no, fix the config)
//	5   load_error     packages failed to load/build   (no, fix the build)
//	130 interrupted    SIGINT / SIGTERM                (maybe)
//
// The `code` strings and numeric values are stable; messages and hints are
// for humans and may change.
const (
	exitOK          = 0
	exitInternal    = 1
	exitUsage       = 2
	exitFindings    = 3
	exitConfig      = 4
	exitLoad        = 5
	exitInterrupted = 130
)

const (
	codeInternal    = "internal"
	codeUsage       = "usage_error"
	codeFindings    = "findings"
	codeConfig      = "config_error"
	codeLoad        = "load_error"
	codeInterrupted = "interrupted"
)

// cliError is a failure classified into the exit-code contract above.
type cliError struct {
	Code     string
	ExitCode int
	Message  string
	Hint     string
	// ShowUsage asks text mode to print the concise usage before the error
	// (clig.dev: show concise help when required arguments are missing).
	ShowUsage bool
}

const (
	docsURL   = "https://github.com/nilpoona/leakhound#readme"
	issuesURL = "https://github.com/nilpoona/leakhound/issues"
)

func (e *cliError) Error() string { return e.Message }

func usageError(hint, format string, args ...any) *cliError {
	if hint == "" {
		hint = "Run 'leakhound --help' for usage."
	}
	return &cliError{Code: codeUsage, ExitCode: exitUsage, Message: fmt.Sprintf(format, args...), Hint: hint}
}

func configError(err error) *cliError {
	return &cliError{
		Code:     codeConfig,
		ExitCode: exitConfig,
		Message:  fmt.Sprintf("invalid configuration: %v", err),
		Hint:     "Check the file passed with --config (default: .leakhound.yaml). See the Configuration section of the README for the schema.",
	}
}

func internalError(format string, args ...any) *cliError {
	return &cliError{Code: codeInternal, ExitCode: exitInternal, Message: fmt.Sprintf(format, args...)}
}
