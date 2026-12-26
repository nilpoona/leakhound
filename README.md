
# leakhound 🐕

A Go static analysis tool that detects accidental logging 
of sensitive struct fields tagged with `sensitive:"true"`, preventing 
data leaks in logs.

## Badges
[![GoTestAndBuild](https://github.com/nilpoona/leakhound/actions/workflows/test.yml/badge.svg)](https://github.com/nilpoona/leakhound/actions/workflows/test.yml)
[![License](https://img.shields.io/github/license/nilpoona/leakhound)](/LICENSE)
[![Release](https://img.shields.io/github/release/nilpoona/leakhound.svg)](https://github.com/nilpoona/leakhound/releases/latest)
[![Go Report Card](https://goreportcard.com/badge/github.com/nilpoona/leakhound)](https://goreportcard.com/report/github.com/nilpoona/leakhound)

## Features
  - **Data Flow Analysis**: Tracks sensitive data through variables, function parameters, and return values
  - **Cross-Package Tracking**: Follows sensitive values across import boundaries — flags both sensitive return values (LH0005) and sink parameters (LH0006) in other packages
  - Detects if struct fields tagged with `sensitive:"true"` are being output by logging functions
  - Supports multiple logging packages: `log/slog`, `log`, and `fmt`
  - **Suppression**: Suppress specific findings with `//noleak:LH0003` inline comments or globally via config
  - **Configurable**: Add support for third-party logging libraries (zap, zerolog, logrus, etc.) via YAML configuration
  - Zero runtime overhead (static analysis only)

## Installation
### As a CLI tool
```bash
go install github.com/nilpoona/leakhound/cmd/leakhound@latest
```

Prebuilt binaries for Linux, macOS and Windows are also attached to each [GitHub release](https://github.com/nilpoona/leakhound/releases). Check the installed version with `leakhound --version`.

leakhound type-checks your code with the Go version it was built with. The prebuilt binaries are built with the latest stable Go at release time. If your Go toolchain is newer than that, the run fails with `load_error` (exit 5) and a hint; reinstall with `go install` so leakhound is built with your Go.

## Usage
### 1. Tag sensitive fields
```go
package main

import (
    "fmt"
    "log/slog"
)

type User struct {
    ID       int
    Name     string
    Password string `sensitive:"true" json:"-"`
    APIKey   string `sensitive:"true" json:"-"`
    Email    string `sensitive:"true" json:"email"`
}

type Config struct {
    Host     string
    Port     int
    Token    string `sensitive:"true"`
    Database string
}
```

### 2. Run static analysis
#### Run as a CLI tool
```bash
# Inspect the current directory (whole-program: cross-package tracking enabled)
leakhound ./...

# Inspect a specific package
leakhound ./internal/...

# Per-package mode (legacy, no cross-package tracking — useful for go vet style integrations)
leakhound --single-package ./...

# The pre-v1.5.0 AST engine
leakhound --engine=ast ./...
```

By default leakhound runs in **whole-program mode**, loading the target packages plus their transitive dependencies (`packages.Load` with `NeedDeps`) so it can follow sensitive values across import boundaries. Use `--single-package` to fall back to the per-package driver if you need `go vet`-compatible output.

**Engines** (`--engine`). Since v1.5.0 the default is the **SSA engine** (`--engine=ssa`). It analyzes Static Single Assignment form, where each assignment creates a new value, so the analysis is flow-sensitive: it does not report a variable that was reassigned to a safe value. It also follows values through `fmt.Sprintf`, `strings.ToUpper`, string concatenation, `interface{}` variables and `logger.With(...)`, and it sees that a function like `redact(u.Password)` returns a clean value.

The **AST engine** (`--engine=ast`) was the default before v1.5.0. Use it if the SSA engine causes a problem, and please [report the problem](https://github.com/nilpoona/leakhound/issues). Both engines report with the same rule IDs, positions and messages wherever they both detect a leak, so `//noleak:` comments and `suppress.rules` apply to either. `--ssa` still works and means `--engine=ssa`.

`--single-package` and the golangci-lint plugin run the AST engine.

#### Output Formats
`leakhound` supports multiple output formats for different use cases:

**Text format (default)**
```bash
# Findings to stdout; summary, hints and errors to stderr
leakhound ./...

# Findings are plain lines on stdout, so they pipe and redirect directly
leakhound ./... | grep LH0006
leakhound ./... > findings.txt
```
Findings use the standard `/path/to/file.go:line:col: message [RULE_ID]` format, one per line on stdout. The summary, next-command suggestions, warnings and errors go to stderr. `--single-package` is the exception: it uses the `go vet`-style driver, which prints findings to stderr.

**SARIF format (v2.1.0)**
```bash
# Machine-readable JSON output to stdout
leakhound --format=sarif ./...

# Save SARIF output to file (exit 3 means findings were written; see Exit codes)
leakhound --format=sarif ./... > results.sarif || [ $? -eq 3 ]
```
**JSON format (for scripts and AI agents)**
```bash
leakhound --format=json ./... | jq '.findings[] | select(.suppressed | not)'
```
stdout holds only the result document (`{"version": ..., "findings": [{"rule_id", "rule", "file", "line", "column", "message", "suppressed", "suppression_kind"}]}`; suppressed findings are included and flagged). Everything leakhound writes to stderr becomes JSON Lines, one object per line, distinguished by `type`:

| type | Content |
|------|---------|
| `note` | Supplementary info, e.g. `{"type":"note","findings":3,"suppressed":1,"packages":2,...}` |
| `warning` | Not a failure on its own but worth knowing: `package_load_error` (a package, or a dependency, failed to load or type-check), `package_not_analyzed` (the SSA engine skipped a package because it or a dependency does not type-check) |
| `next_command` | A follow-up command, ready to run as-is: `{"type":"next_command","description":...,"command":...}` |
| `error` | The failure behind a non-zero exit, always the last line: `{"type":"error","code":"findings","exit_code":3,"message":...,"hint":...}` |

`type`, `code` and `exit_code` are a stable contract; `message`, `description` and `hint` are prose for humans and may change.

#### Exit codes
Exit codes are grouped by whether re-running without changes can succeed, so CI and agents can branch on them without parsing text:

| Exit | `code` | Meaning |
|------|--------|---------|
| 0 | — | No unsuppressed findings |
| 1 | `internal` | Unexpected failure (a leakhound bug) |
| 2 | `usage_error` | Invalid flags or arguments |
| 3 | `findings` | Unsuppressed findings were reported |
| 4 | `config_error` | Config file missing or invalid |
| 5 | `load_error` | Packages, or their dependencies, failed to load or build (results may be incomplete; takes precedence over 3) |
| 130 | `interrupted` | Interrupted by SIGINT/SIGTERM |

The contract covers the default whole-program mode with either engine. `--single-package` delegates to the `go vet`-style driver and keeps its codes: 0 ok, 1 error, 3 findings.

**CI: exit 3 when writing SARIF.** Findings make leakhound exit 3 in every format, including `--format=sarif`. If a later step uploads the SARIF file, let exit 3 through so that step still runs, while any other failure still stops the job:

```bash
leakhound --format=sarif ./... > results.sarif || [ $? -eq 3 ]
```

In GitHub Actions you can instead mark the analysis step `continue-on-error: true`, or run the upload step with `if: always()`.

leakhound never reads stdin or prompts, so it is safe to run non-interactively. Progress lines ("Loading packages...") appear only when stderr is a terminal, so CI logs and agent transcripts stay clean. When a config file is read, implicitly or via `--config`, leakhound says so (`Using config .leakhound.yaml`). Suggested next commands never include a concrete `//noleak:` directive: whether a finding is a false positive is a judgment call, not something to copy and paste.

SARIF (Static Analysis Results Interchange Format) is an industry-standard format for static analysis results. It integrates with:
- GitHub Advanced Security (Code Scanning)
- Visual Studio Code
- Azure DevOps
- GitLab
- Other CI/CD platforms

The SARIF output includes:
- Rule metadata with severity levels
- Precise source locations (file path, line, column)
- Detailed descriptions for each finding
- Tool version information

### 3. Nested struct support
`leakhound` can also detect sensitive fields in nested/embedded structs:

```go
type Config struct {
    Secret string `sensitive:"true"`
}

type WrapConfig struct {
    Config  // Embedded struct with sensitive field
    Description string
}

wrapConfig := WrapConfig{...}

// ✅ Both cases will be detected
slog.Info("wrapConfig", wrapConfig)              // Detects embedded sensitive fields
slog.Info("secret", wrapConfig.Config.Secret)    // Detects nested field access
```

## Design Philosophy
### Why static analysis?
`leakhound` uses **static analysis** rather than **runtime masking**.

#### Advantages of Static Analysis
  - ✅ **Preventative**: Find issues at the code review stage.
  - ✅ **Zero runtime cost**: No performance impact during execution.
  - ✅ **Reliable prevention**: Blocks sensitive data before it can be logged.

## Supported Logging Libraries

### Built-in Support (No Configuration Required)
  - ✅ `log/slog` (Go 1.21+)
  - ✅ `*slog.Logger` type custom loggers
  - ✅ `log` (standard log package)
  - ✅ `*log.Logger` type custom loggers
  - ✅ `fmt` (Printf, Println, Print, etc.)

### Third-party Libraries (via Configuration)
  - ✅ `go.uber.org/zap` ([example config](examples/zap.yaml))
  - ✅ `github.com/rs/zerolog` ([example config](examples/zerolog.yaml))
  - ✅ `github.com/sirupsen/logrus` ([example config](examples/logrus.yaml))
  - ✅ Any custom logging library

## Configuration

### Quick Start

For standard libraries (`log`, `log/slog`, `fmt`), no configuration is needed. Just run:

```bash
leakhound ./...
```

### Adding Third-party Logger Support

To detect sensitive data in third-party logging libraries like zap, zerolog, or logrus:
Note: The provided configuration files only cover commonly used methods for each library. They do not cover all methods, so please customize them as needed.

1. **Download a pre-made configuration**:

```bash
# For zap
curl -o .leakhound.yaml https://raw.githubusercontent.com/nilpoona/leakhound/main/examples/zap.yaml

# For zerolog
curl -o .leakhound.yaml https://raw.githubusercontent.com/nilpoona/leakhound/main/examples/zerolog.yaml

# For logrus
curl -o .leakhound.yaml https://raw.githubusercontent.com/nilpoona/leakhound/main/examples/logrus.yaml
```


2. **Run leakhound**:

```bash
leakhound ./...
```

The tool will automatically find `.leakhound.yaml` in the current directory.

### Custom Configuration

Create a `.leakhound.yaml` file in your project root:

```yaml
targets:
  - package: "go.uber.org/zap"
    methods:
      - receiver: "*Logger"
        names:
          - "Info"
          - "Debug"
          - "Error"
      - receiver: "*SugaredLogger"
        names:
          - "Infow"
          - "Debugw"
```

Or specify a custom path:

```bash
leakhound --config path/to/config.yaml ./...
```

### Configuration Format

```yaml
targets:
  - package: "go.uber.org/zap"           # Package import path
    functions:                            # Package-level functions (optional)
      - "Info"
      - "Debug"
    methods:                              # Methods on specific types (optional)
      - receiver: "*Logger"               # Receiver type (* for pointer)
        names:                            # Method names
          - "Info"
          - "Debug"

suppress:
  rules:                                  # Rule IDs to suppress globally (optional)
    - "LH0003"
```

**Requirements**:
- At least one of `functions` or `methods` must be specified per target
- Package paths must be lowercase: `a-z`, `0-9`, `.`, `-`, `/`
- Function and method names must be valid Go identifiers
- Receiver types can be pointer (`*Logger`) or value (`Logger`)
- `suppress.rules` values must be one of: `LH0001`, `LH0002`, `LH0003`, `LH0004`, `LH0005`, `LH0006`

**Limits** (to prevent abuse):
- Maximum 20 targets
- Maximum 50 functions per target
- Maximum 10 method configs per target
- Maximum 50 method names per method config

See [examples/](examples/) for more configuration examples.

## Suppression

Sometimes a specific finding is intentional or already handled upstream. leakhound provides two ways to suppress findings.

### Inline comment suppression

Place a `//noleak:RULE_ID` directive on the **same line** as the flagged statement, or on the **immediately preceding line**. For a call that spans several lines, the directive may go above the call (or on its first line) even though the finding is reported at the argument further down. A directive on the preceding line must be alone on its line: a trailing directive belongs to the code on its own line, not to the next statement. A directive above an `if` or `for` statement does not reach the calls inside its body:

```go
// Same-line suppression
slog.Info("user", u) //noleak:LH0003

// Preceding-line suppression (useful for multi-line calls)
//noleak:LH0003
slog.Info(
    "user",
    u,
)

// Suppress all rules on this line
slog.Info("user", u) //noleak:all

// Trailing explanation is allowed
slog.Info("user", u) //noleak:LH0003 MaskedUser applied upstream
```

> **Note**: `// noleak:` (space after `//`) is not recognised. The directive must start with `//noleak:`.

### Config-level suppression

To suppress a rule globally across the entire project, add it to `.leakhound.yaml`:

```yaml
suppress:
  rules:
    - "LH0003"   # never report struct-level findings
```

Valid values: `LH0001`, `LH0002`, `LH0003`, `LH0004`, `LH0005`, `LH0006`.

Config-level suppressions appear in SARIF output with `kind: "external"`; inline comment suppressions appear with `kind: "inSource"`.

## Advanced Detection: Data Flow Tracking

### Variable Assignments
```go
// ✅ Variable assignment tracking
password := user.Password
slog.Info("msg", "pass", password)  // Detected!
log.Println("password:", password)  // Detected!
fmt.Printf("secret: %s", password)  // Detected!
```

### Function Parameters (same package)
```go
// ✅ Function parameter tracking
func logValue(val string) {
    slog.Info("msg", val)  // Detected!
}

password := user.Password
logValue(password)  // Tracks sensitive data through function call
```

### Nested Function Calls
```go
// ✅ Nested function call tracking
func inner(data string) {
    log.Println(data)  // Detected!
}

func outer(val string) {
    inner(val)  // Tracks through multiple levels
}

password := user.Password
outer(password)  // Tracks up to 5 levels deep
```

### Variadic Arguments
```go
// ✅ Direct variadic parameter logging
func logDirect(vals ...interface{}) {
    slog.Info("data", vals)  // Detected!
}

// ✅ Range iteration over variadic parameters
func logMultiple(vals ...string) {
    for _, v := range vals {
        slog.Info("msg", v)  // Detected! Range variable tracking supported
    }
}

password := user.Password
logDirect("msg", password, "other")  // Tracks sensitive data in variadic args
logMultiple("safe", password)         // Tracks through range iteration
```

### Cross-Package Tracking (whole-program mode)
```go
// pkg secret
func GetPassword(u User) string { return u.Password }
func LogIt(p string) { slog.Info("p", "v", p) }

// pkg app
import "example.com/myapp/secret"

slog.Info("pw", "v", secret.GetPassword(u))  // ⚠️ LH0005 (sensitive return)
secret.LogIt(u.Password)                      // ⚠️ LH0006 (sensitive sink)
```

Cross-package tracking is enabled by default; use `--single-package` to disable.

### Return Values
```go
// ✅ Single return value tracking
func getPassword(user User) string {
    return user.Password
}

// Direct use
slog.Info("msg", getPassword(user))  // Detected!

// Via variable
password := getPassword(user)
log.Println(password)  // Detected!

// ✅ Multi-value return tracking 
func getPasswordAndErr(user User) (string, error) {
    return user.Password, nil
}

password, err := getPasswordAndErr(user)
slog.Info("msg", password)  // Detected! (position 0 is sensitive)
slog.Info("msg", err)       // Not detected (position 1 is not sensitive)
```

## Limitations
Due to the nature of static analysis, there are the following limitations:

### Cases that cannot be detected
```go
// ❌ Via reflection
val := reflect.ValueOf(user).FieldByName("Password")
slog.Info("msg", "pass", val.Interface())

// ❌ Calls through an interface method are not followed
type Secreter interface{ Secret() string } // User.Secret returns u.Password
func logSecret(s Secreter) {
    slog.Info("msg", "pass", s.Secret())
}
```

### AST engine only (`--engine=ast`, `--single-package`, golangci-lint plugin)
The default SSA engine handles these; the AST engine does not:
```go
// ❌ Reassignments: the AST engine is flow-insensitive
password := user.Password  // Sensitive
password = "safe-value"    // Overwritten
slog.Info("msg", password) // Still reported (false positive)

// ❌ Via an interface variable
var data interface{} = user.Password
slog.Info("msg", "pass", data) // Not reported

// ❌ Transformed into a variable
s := strings.ToUpper(user.Password)
slog.Info("msg", "pass", s) // Not reported

// ❌ Attributes bound with logger.With
logger.With("user", user).Info("msg") // Not reported
```

### Cases that can be detected

#### slog package (including *slog.Logger type)
```go
// ✅ Direct field access
slog.Info("msg", "pass", user.Password)
logger.Info("msg", "pass", user.Password)  // logger is *slog.Logger

// ✅ Variable assignments
password := user.Password
slog.Info("msg", "pass", password)  // Tracked!
logger.Error("msg", "pass", password)  // Tracked!

// ✅ When wrapped by slog.String, etc.
slog.Info("msg", slog.String("pass", user.Password))

// ✅ Via a pointer
userPtr := &user
slog.Info("msg", "pass", userPtr.Password)

// ✅ Entire struct containing sensitive fields
slog.Info("user data", user)                    // Detects if user has sensitive fields
slog.Info("user data", slog.Any("data", user))  // Also detects in nested function calls
logger.Error("config", config)                  // *slog.Logger detects struct with sensitive fields

// ✅ All *slog.Logger methods
logger.Debug("msg", "secret", user.Password)
logger.Error("msg", "secret", user.Password)
logger.Warn("msg", "secret", user.Password)
logger.InfoContext(ctx, "msg", "secret", user.Password)
logger.ErrorContext(ctx, "msg", "secret", user.Password)
logger.WarnContext(ctx, "msg", "secret", user.Password)
logger.DebugContext(ctx, "msg", "secret", user.Password)
logger.Log(ctx, slog.LevelInfo, "msg", "secret", user.Password)
logger.LogAttrs(ctx, slog.LevelInfo, "msg", slog.String("pass", user.Password))

// ✅ With method chaining (edge case)
logger.With("key", "val").Info("config", config)  // Detects even after With()

// ✅ Nested/embedded structs with sensitive fields
type WrapConfig struct {
    Config  // Embedded struct with sensitive field
}
wrapConfig := WrapConfig{...}
slog.Info("wrapConfig", wrapConfig)              // Detects embedded sensitive fields
slog.Info("secret", wrapConfig.Config.Secret)    // Detects nested field access
```

#### log package (including *log.Logger type)
```go
// ✅ Direct field access
log.Print("secret:", user.Password)
log.Printf("secret: %s", user.Password)
log.Println("secret:", user.Password)
customLogger.Print("token:", config.Token)  // customLogger is *log.Logger

// ✅ Variable assignments
p := user.Password
log.Println("password:", p)  // Tracked!
customLogger.Print("token:", p)  // Tracked!

// ✅ All log package functions
log.Fatal("secret:", user.Password)
log.Fatalf("secret: %s", user.Password)
log.Fatalln("secret:", user.Password)
log.Panic("secret:", user.Password)
log.Panicf("secret: %s", user.Password)
log.Panicln("secret:", user.Password)

// ✅ Entire struct containing sensitive fields
log.Print("config:", config)              // Detects if config has sensitive fields
log.Printf("config: %+v", config)         // Detects with format verbs
customLogger.Println("user:", user)       // *log.Logger detects struct with sensitive fields

// ✅ All *log.Logger methods
customLogger.Fatal("secret:", user.Password)
customLogger.Fatalf("secret: %s", user.Password)
customLogger.Fatalln("secret:", user.Password)
customLogger.Panic("secret:", user.Password)
customLogger.Panicf("secret: %s", user.Password)
customLogger.Panicln("secret:", user.Password)
customLogger.Output(2, user.Password)

// ✅ Nested/embedded structs with sensitive fields
type WrapConfig struct {
    Config  // Embedded struct with sensitive field
}
wrapConfig := WrapConfig{...}
log.Print("wrapConfig:", wrapConfig)             // Detects embedded sensitive fields
log.Println("secret:", wrapConfig.Config.Secret) // Detects nested field access
```

#### fmt package
```go
// ✅ Direct field access
fmt.Println(user.Password)
fmt.Printf("password: %s", user.Password)
fmt.Print("token:", config.Token)

// ✅ Variable assignments
secret := config.APIKey
fmt.Printf("key: %s", secret)  // Tracked!

// ✅ Via a pointer
userPtr := &user
fmt.Println(userPtr.Password)

// ✅ Entire struct containing sensitive fields
fmt.Println(user)           // Detects if user has sensitive fields
fmt.Printf("%+v", user)     // Detects with format verbs
fmt.Printf("%#v", config)   // Detects with any format

// ✅ Multiple arguments
fmt.Println("User:", user.Name, "Pass:", user.Password)  // Detects Password

// ✅ Nested/embedded structs with sensitive fields
type WrapConfig struct {
    Config  // Embedded struct with sensitive field
}
wrapConfig := WrapConfig{...}
fmt.Println("wrapConfig:", wrapConfig)             // Detects embedded sensitive fields
fmt.Printf("secret: %s", wrapConfig.Config.Secret) // Detects nested field access
```

## Example Detection Output
Each finding includes a rule ID suffix (`[LH0001]`–`[LH0006]`) so you know which ID to use in a suppression directive:

```bash
$ leakhound ./...
./main.go:15:2: sensitive field 'User.Password' should not be logged (tagged with sensitive:"true") [LH0004]
./main.go:18:27: variable "password" contains sensitive field "User.Password" (tagged with sensitive:"true") [LH0001]
./main.go:23:19: variable "val" contains sensitive field "User.Password" (tagged with sensitive:"true") [LH0001]
./config.go:34:19: function call returns sensitive field "Config.APIKey" (tagged with sensitive:"true") [LH0002]
./user.go:10:14: struct 'User' contains sensitive fields and should not be logged entirely [LH0003]
./app.go:13:25: cross-package function call returns sensitive field "User.Password" (callee in "example.com/secret") [LH0005]
./app.go:20:15: sensitive field "User.Password" is passed to cross-package function "LogIt" whose parameter "payload" is logged downstream [LH0006]
```

| Rule ID | Meaning |
|---------|---------|
| LH0001 | Variable contains sensitive data |
| LH0002 | Function call returns sensitive data |
| LH0003 | Struct with sensitive fields logged entirely |
| LH0004 | Sensitive struct field directly accessed |
| LH0005 | Cross-package function returns sensitive data (logged in caller) |
| LH0006 | Sensitive value passed to cross-package function that logs the parameter |
