package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/token"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/nilpoona/leakhound"
	"github.com/nilpoona/leakhound/config"
	"github.com/nilpoona/leakhound/detector"
	"github.com/nilpoona/leakhound/detector/ssa"
	"github.com/nilpoona/leakhound/reporter/sarif"
	"golang.org/x/tools/go/analysis/singlechecker"
	"golang.org/x/tools/go/packages"
	gossa "golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

const (
	formatText  = "text"
	formatJSON  = "json"
	formatSARIF = "sarif"
)

const usageText = `leakhound detects struct fields tagged sensitive:"true" that reach logging calls.

Usage:
  leakhound [flags] <package patterns>

Examples:
  leakhound ./...
  leakhound --format=json ./... | jq '.findings[]'
  leakhound --format=sarif ./... > leakhound.sarif

Flags:
  --format=text|json|sarif  Output format (default: text)
                              text:  findings on stdout, messages on stderr
                              json:  findings as one JSON document on stdout;
                                     stderr is JSON Lines (type: note, warning,
                                     next_command, error)
                              sarif: SARIF v2.1.0 on stdout
  --config=PATH             Config file (default: .leakhound.yaml if present)
  --engine=ssa|ast          Analysis engine (default: ssa)
                              ssa: flow-sensitive SSA data flow
                              ast: the pre-v1.5.0 default; flow-insensitive
  --ssa                     Same as --engine=ssa (kept for compatibility)
  --single-package          Per-package driver (go vet style; ast engine only;
                            no cross-package tracking; text and sarif only)
  --version                 Print version and exit
  -h, --help                Show this help

leakhound never reads stdin and never prompts.

Exit codes (stable; branch on these, not on message text).
Not covered: --single-package, which keeps go vet's codes (0 ok, 1 error,
3 findings).

  0    no unsuppressed findings
  1    internal       unexpected failure
  2    usage_error    invalid flags or arguments
  3    findings       unsuppressed findings were reported
  4    config_error   config file missing or invalid
  5    load_error     packages (or dependencies) failed to load, or
                      patterns matched nothing
  130  interrupted    interrupted by signal

Suppress a finding you have confirmed is safe with //noleak:<RULE_ID> on the
same line or the line above it.

Docs:   https://github.com/nilpoona/leakhound#readme
Issues: https://github.com/nilpoona/leakhound/issues
`

// shortUsageText is shown in text mode when no package patterns are given.
const shortUsageText = `leakhound detects struct fields tagged sensitive:"true" that reach logging calls.

Usage: leakhound [flags] <package patterns>
  leakhound ./...
  leakhound --format=json ./...

Run 'leakhound --help' for all flags and exit codes.

`

type options struct {
	format        string
	configPath    string
	engine        string
	singlePackage bool
	version       bool
	help          bool
	patterns      []string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// run is the testable CLI body. It returns the process exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	opts, perr := parseArgs(args)

	// Pick the stderr format as early as possible so even usage errors are
	// structured when the caller asked for JSON.
	format := formatText
	if opts != nil {
		format = opts.format
	} else if wantsJSON(args) {
		format = formatJSON
	}
	tty := isTerminal(stderr)
	em := newEmitter(format, stderr, tty)

	if perr != nil {
		em.error(perr)
		return perr.ExitCode
	}
	if opts.help {
		fmt.Fprint(stdout, usageText)
		return exitOK
	}
	if opts.version {
		if opts.format == formatJSON {
			json.NewEncoder(stdout).Encode(map[string]string{"version": sarif.Version})
		} else {
			fmt.Fprintf(stdout, "leakhound %s\n", sarif.Version)
		}
		return exitOK
	}

	if opts.singlePackage {
		// singlechecker owns flag parsing, output and os.Exit in this mode, and
		// never looks at ctx: restore Go's default kill-on-signal behaviour so
		// Ctrl-C still stops it.
		signal.Reset(os.Interrupt, syscall.SIGTERM)
		os.Args = append([]string{os.Args[0], "-format=" + opts.format}, opts.singleCheckerArgs()...)
		singlechecker.Main(leakhound.Analyzer)
		return exitOK
	}

	// The analysis goroutine may outlive run after an interrupt. Route its
	// output through gates that are closed before "interrupted" is written,
	// so that error line really is the last thing on stderr.
	outGate, errGate := &gatedWriter{w: stdout}, &gatedWriter{w: stderr}
	em = newEmitter(format, errGate, tty)
	interrupted := func() int {
		outGate.close()
		errGate.close()
		newEmitter(format, stderr, tty).error(&cliError{
			Code: codeInterrupted, ExitCode: exitInterrupted, Message: "interrupted",
			Hint: "Re-run the same command to analyze again.",
		})
		return exitInterrupted
	}

	type result struct{ code int }
	done := make(chan result, 1)
	analyzeFn := analyzeFunc // read once: the goroutine may outlive run on interrupt
	go func() {
		// A panic would otherwise exit with Go's default status 2, which
		// collides with usage_error in the exit-code contract.
		defer func() {
			if r := recover(); r != nil {
				done <- result{fail(em, &cliError{
					Code: codeInternal, ExitCode: exitInternal,
					Message: fmt.Sprintf("analyzer panicked: %v", r),
					Hint:    "This is a leakhound bug. Please report it at " + issuesURL + " with 'leakhound --version' and the code that triggers it.",
				})}
			}
		}()
		done <- result{analyzeFn(ctx, opts, outGate, em)}
	}()

	select {
	case r := <-done:
		// select picks randomly when both are ready; a cancelled context
		// always wins so the exit code is deterministic.
		if r.code == exitInterrupted || ctx.Err() != nil {
			return interrupted()
		}
		return r.code
	case <-ctx.Done():
		return interrupted()
	}
}

func (o *options) singleCheckerArgs() []string {
	var out []string
	if o.configPath != "" {
		out = append(out, "-config="+o.configPath)
	}
	return append(out, o.patterns...)
}

func wantsJSON(args []string) bool {
	for i, a := range args {
		if a == "--format=json" || a == "-format=json" {
			return true
		}
		if (a == "--format" || a == "-format") && i+1 < len(args) && args[i+1] == "json" {
			return true
		}
	}
	return false
}

// Analysis engines (--engine).
const (
	engineSSA = "ssa"
	engineAST = "ast"
)

// parseArgs parses flags interspersed with package patterns (both
// `leakhound --engine=ast ./...` and `leakhound ./... --engine=ast` work). Unknown flags
// are usage errors rather than being silently treated as patterns.
func parseArgs(args []string) (*options, *cliError) {
	opts := &options{}
	fs := flag.NewFlagSet("leakhound", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.format, "format", formatText, "")
	fs.StringVar(&opts.configPath, "config", "", "")
	fs.StringVar(&opts.engine, "engine", engineSSA, "")
	ssaFlag := fs.Bool("ssa", false, "")
	fs.BoolVar(&opts.singlePackage, "single-package", false, "")
	fs.BoolVar(&opts.version, "version", false, "")

	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				opts.help = true
				return opts, nil
			}
			return nil, flagError(err)
		}
		remaining := fs.Args()
		consumed := len(rest) - len(remaining)
		if consumed > 0 && rest[consumed-1] == "--" {
			opts.patterns = append(opts.patterns, remaining...)
			break
		}
		if len(remaining) == 0 {
			break
		}
		opts.patterns = append(opts.patterns, remaining[0])
		rest = remaining[1:]
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	switch opts.format {
	case formatText, formatJSON, formatSARIF:
	default:
		hint := "Use one of: --format=text, --format=json, --format=sarif."
		if s := suggest(opts.format, []string{formatText, formatJSON, formatSARIF}); s != "" {
			hint = fmt.Sprintf("Did you mean --format=%s? ", s) + hint
		}
		return nil, usageError(hint, "unknown output format %q", opts.format)
	}
	switch opts.engine {
	case engineSSA, engineAST:
	default:
		hint := "Use one of: --engine=ssa, --engine=ast."
		if s := suggest(opts.engine, []string{engineSSA, engineAST}); s != "" {
			hint = fmt.Sprintf("Did you mean --engine=%s? ", s) + hint
		}
		return nil, usageError(hint, "unknown engine %q", opts.engine)
	}
	if opts.help || opts.version {
		return opts, nil
	}
	if *ssaFlag && opts.engine != engineSSA {
		return nil, usageError("Drop --ssa (it means --engine=ssa).", "--ssa and --engine=%s cannot be combined", opts.engine)
	}
	if opts.singlePackage {
		// The per-package driver runs the AST engine only.
		if *ssaFlag || (explicit["engine"] && opts.engine == engineSSA) {
			return nil, usageError("Drop --single-package to use the SSA engine.", "--single-package does not support the ssa engine")
		}
		opts.engine = engineAST
	}
	if opts.singlePackage && opts.format == formatJSON {
		return nil, usageError("Use --format=text or --format=sarif with --single-package, or drop --single-package.",
			"--format=json is not supported with --single-package")
	}
	if len(opts.patterns) == 0 {
		e := usageError("Pass at least one package pattern, e.g. 'leakhound ./...'.", "no package patterns given")
		e.ShowUsage = true
		return nil, e
	}
	return opts, nil
}

// analyzeFunc is the analysis entry point used by run; tests replace it to
// exercise panic recovery and interruption deterministically.
var analyzeFunc = analyze

// analyze runs whole-program (SSA or AST) analysis and reports the result.
func analyze(ctx context.Context, opts *options, stdout io.Writer, em emitter) int {
	workDir, err := os.Getwd()
	if err != nil {
		return fail(em, internalError("failed to get working directory: %v", err))
	}

	cfg, err := config.LoadConfig(opts.configPath)
	if err != nil {
		return fail(em, configError(err))
	}
	// clig.dev: make reading files the user did not pass explicit.
	if path := configInUse(opts.configPath); path != "" {
		em.note("Using config "+path, map[string]any{"config": path})
	}

	em.progress("Loading packages...")

	pkgCfg := &packages.Config{
		Context: ctx,
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
			packages.NeedImports | packages.NeedDeps | packages.NeedTypes |
			packages.NeedTypesSizes | packages.NeedSyntax | packages.NeedTypesInfo,
		Tests: false,
		Dir:   workDir,
		Fset:  token.NewFileSet(),
	}

	pkgs, err := packages.Load(pkgCfg, opts.patterns...)
	// Cancellation surfaces as load failures; report it as an interrupt
	// (run writes the error line) rather than as load_error.
	if ctx.Err() != nil {
		return exitInterrupted
	}
	if err != nil {
		return fail(em, &cliError{
			Code: codeLoad, ExitCode: exitLoad,
			Message: fmt.Sprintf("failed to load packages: %v", err),
			Hint:    "Run 'go list " + quoteAll(opts.patterns) + "' to see why the patterns do not load.",
		})
	}
	if len(pkgs) == 0 {
		return fail(em, &cliError{
			Code: codeLoad, ExitCode: exitLoad,
			Message: fmt.Sprintf("package patterns matched no packages: %s", strings.Join(opts.patterns, " ")),
			Hint:    "Check the patterns relative to the current directory, e.g. 'leakhound ./...'.",
		})
	}

	// Surface load errors but continue with whatever loaded successfully
	// (matches staticcheck/gosec). The run still exits with load_error so a
	// partial analysis is never mistaken for a clean one.
	loadErrors := 0
	toolchainTooNew := false
	warned := make(map[string]bool) // one warning per distinct message
	// Count errors in dependencies too: a root that imports a broken
	// package loads without errors of its own but cannot be fully analyzed.
	packages.Visit(pkgs, nil, func(pkg *packages.Package) {
		for _, perr := range pkg.Errors {
			loadErrors++
			if isToolchainSkew(perr.Msg) {
				toolchainTooNew = true
			}
			if msg := perr.Error(); !warned[msg] {
				warned[msg] = true
				em.warning("package_load_error", msg)
			}
		}
	})

	allPkgs := flattenWithDeps(pkgs)
	em.progress(fmt.Sprintf("Analyzing %d package(s)...", len(allPkgs)))

	var findings []detector.Finding
	if opts.engine == engineSSA {
		var skipped []string
		findings, skipped, err = analyzeSSA(allPkgs, pkgCfg.Fset, &cfg)
		if err != nil {
			return fail(em, internalError("%v", err))
		}
		for _, path := range skipped {
			// Counted as a load error above (the package or a dependency
			// failed to type-check), so the run exits load_error.
			em.warning("package_not_analyzed", fmt.Sprintf(
				"%s was not analyzed: it or a dependency does not type-check", path))
		}
	} else {
		world := detector.NewWorldView(pkgCfg.Fset, allPkgs)
		wp := detector.NewWholeProgramCollector(world, &cfg)
		wp.Collect()
		findings = wp.Analyze()
	}

	filter := &detector.SuppressionFilter{}
	filter.Build(collectFiles(allPkgs), pkgCfg.Fset)
	findings = filter.Apply(findings, pkgCfg.Fset, &cfg)

	reported, suppressed := countFindings(findings)

	switch opts.format {
	case formatSARIF:
		rep := sarif.NewAggregatingReporter(workDir)
		rep.AddFindings(findings, pkgCfg.Fset)
		if err := rep.Report(stdout); err != nil {
			return fail(em, internalError("failed to write SARIF: %v", err))
		}
	case formatJSON:
		if err := writeJSON(stdout, findings, pkgCfg.Fset, workDir); err != nil {
			return fail(em, internalError("failed to write JSON: %v", err))
		}
	default:
		for _, f := range findings {
			if f.Suppressed {
				continue
			}
			pos := pkgCfg.Fset.Position(f.Pos)
			writeTextFinding(stdout, relPath(workDir, pos.Filename), pos.Line, pos.Column, f.Message, f.SARIFRuleID())
		}
	}

	em.note(summaryMessage(reported, suppressed, len(pkgs)), map[string]any{
		"findings": reported, "suppressed": suppressed, "packages": len(pkgs), "engine": opts.engine,
	})

	if reported > 0 {
		em.note("If a finding is a confirmed false positive, add //noleak:<RULE_ID> on the same line or the line above it.", nil)
		if opts.format != formatSARIF {
			em.nextCommand("Save the results as SARIF for code scanning:",
				opts.command(formatSARIF)+" > leakhound.sarif")
		}
		em.nextCommand("Re-run after fixing to confirm:", opts.command(opts.format))
	}

	if loadErrors > 0 {
		hint := "Fix the build first; 'go build " + quoteAll(opts.patterns) + "' shows the errors."
		if toolchainTooNew {
			// go/types is compiled into leakhound: a binary built with an
			// older Go cannot type-check a newer standard library, so every
			// package fails to load. Re-running cannot help; rebuilding can.
			hint = fmt.Sprintf("This leakhound was built with %s, older than your Go toolchain, "+
				"and cannot load its standard library. Reinstall it with your Go: "+
				"go install github.com/nilpoona/leakhound/cmd/leakhound@latest", runtime.Version())
		}
		return fail(em, &cliError{
			Code: codeLoad, ExitCode: exitLoad,
			Message: fmt.Sprintf("%d package load error(s); results may be incomplete", loadErrors),
			Hint:    hint,
		})
	}
	if reported > 0 {
		return fail(em, &cliError{
			Code: codeFindings, ExitCode: exitFindings,
			Message: fmt.Sprintf("%d unsuppressed finding(s)", reported),
			Hint:    "Stop logging the sensitive values, or suppress confirmed false positives with //noleak:<RULE_ID>.",
		})
	}
	return exitOK
}

func fail(em emitter, e *cliError) int {
	em.error(e)
	return e.ExitCode
}

// command rebuilds the current invocation with the given format, quoted so
// it can be copied and run verbatim.
func (o *options) command(format string) string {
	parts := []string{"leakhound"}
	if format != formatText {
		parts = append(parts, "--format="+format)
	}
	if o.configPath != "" {
		parts = append(parts, shellQuote("--config="+o.configPath))
	}
	if o.engine == engineAST {
		parts = append(parts, "--engine="+engineAST)
	}
	return strings.Join(parts, " ") + " " + quoteAll(o.patterns)
}

func quoteAll(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = shellQuote(s)
	}
	return strings.Join(q, " ")
}

func summaryMessage(reported, suppressed, pkgs int) string {
	msg := fmt.Sprintf("%d finding(s) in %d package(s)", reported, pkgs)
	if suppressed > 0 {
		msg += fmt.Sprintf(" (%d suppressed)", suppressed)
	}
	return msg + "."
}

func countFindings(findings []detector.Finding) (reported, suppressed int) {
	for _, f := range findings {
		if f.Suppressed {
			suppressed++
		} else {
			reported++
		}
	}
	return reported, suppressed
}

type jsonFinding struct {
	RuleID          string `json:"rule_id"`
	Rule            string `json:"rule"`
	File            string `json:"file"`
	Line            int    `json:"line"`
	Column          int    `json:"column"`
	Message         string `json:"message"`
	Suppressed      bool   `json:"suppressed"`
	SuppressionKind string `json:"suppression_kind,omitempty"`
}

type jsonResult struct {
	Version  string        `json:"version"`
	Findings []jsonFinding `json:"findings"`
}

// writeJSON emits all findings (suppressed ones included and flagged, as in
// SARIF) as one JSON document.
func writeJSON(w io.Writer, findings []detector.Finding, fs *token.FileSet, workDir string) error {
	out := jsonResult{Version: sarif.Version, Findings: make([]jsonFinding, 0, len(findings))}
	for _, f := range findings {
		pos := fs.Position(f.Pos)
		out.Findings = append(out.Findings, jsonFinding{
			RuleID:          f.SARIFRuleID(),
			Rule:            f.RuleID,
			File:            relPath(workDir, pos.Filename),
			Line:            pos.Line,
			Column:          pos.Column,
			Message:         f.Message,
			Suppressed:      f.Suppressed,
			SuppressionKind: f.SuppressionKind,
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func relPath(workDir, path string) string {
	if rel, err := filepath.Rel(workDir, path); err == nil && !strings.HasPrefix(rel, "..") {
		return "./" + filepath.ToSlash(rel)
	}
	return path
}

// isToolchainSkew reports whether a load error says the Go toolchain is newer
// than the one leakhound was built with ("package requires newer Go version
// go1.27 (application built with go1.26)"). go/types is compiled into the
// binary, so it rejects standard-library sources from a newer Go.
func isToolchainSkew(msg string) bool {
	return strings.Contains(msg, "requires newer Go version")
}

// analyzeSSA performs SSA-based whole-program analysis. It also returns the
// paths of the packages it could not analyze: SSA is built only for
// well-typed packages, and go/packages marks a package ill-typed when any of
// its dependencies is.
func analyzeSSA(allPkgs []*packages.Package, fs *token.FileSet, cfg *config.Config) ([]detector.Finding, []string, error) {
	// GlobalDebug records which expression produced each value, so findings
	// can be classified and positioned like the default engine's.
	prog, ssaPkgs := ssautil.AllPackages(allPkgs, gossa.GlobalDebug)
	var skipped []string
	for i, p := range ssaPkgs {
		if p == nil {
			skipped = append(skipped, allPkgs[i].PkgPath)
		}
	}
	slices.Sort(skipped)
	// Build only the target packages: the engine reads no other function
	// bodies (calls into the standard library are judged by signature), and
	// AllPackages also creates every imported stdlib package. Build on this
	// goroutine rather than via prog.Build(), which fans out to goroutines
	// whose panics cannot be recovered by the caller.
	for _, p := range ssaPkgs {
		if p != nil {
			p.Build()
		}
	}
	if len(ssaPkgs) == 0 {
		return nil, nil, fmt.Errorf("no SSA packages built")
	}

	analyzer := ssa.NewSSAAnalyzer(prog, fs)
	analyzer.SetConfig(cfg)
	analyzer.SetTargetPackages(ssaPkgs)
	analyzer.Analyze()

	ssaFindings := analyzer.GetFindings()
	findings := make([]detector.Finding, len(ssaFindings))
	for i, sf := range ssaFindings {
		findings[i] = detector.Finding{Pos: sf.Pos, Message: sf.Message, RuleID: sf.RuleID}
	}
	return findings, skipped, nil
}

// flattenWithDeps returns the input packages plus all transitively imported
// packages with parsed syntax. Whole-program analysis needs callee bodies in
// every package the user's code touches, not just the top-level patterns.
func flattenWithDeps(roots []*packages.Package) []*packages.Package {
	seen := make(map[string]*packages.Package)
	var visit func(p *packages.Package, isRoot bool)
	visit = func(p *packages.Package, isRoot bool) {
		if p == nil {
			return
		}
		if _, ok := seen[p.PkgPath]; ok {
			return
		}
		// Only retain packages whose syntax we have. Packages.Load may
		// surface stdlib entries with NeedDeps but without Syntax depending
		// on the Mode bits — we keep just the ones we can analyze.
		if p.TypesInfo == nil || p.Types == nil {
			return
		}
		// Skip standard-library dependencies: the cross-package worklist would
		// otherwise re-scan every stdlib function body on each convergence
		// iteration for no benefit (logging calls are detected directly via
		// type info). Roots are always kept in case the user explicitly targets
		// such a package.
		if !isRoot && detector.IsStdlibPackagePath(p.PkgPath) {
			return
		}
		seen[p.PkgPath] = p
		for _, imp := range p.Imports {
			visit(imp, false)
		}
	}
	for _, r := range roots {
		visit(r, true)
	}
	out := make([]*packages.Package, 0, len(seen))
	for _, p := range seen {
		out = append(out, p)
	}
	return out
}

func collectFiles(pkgs []*packages.Package) []*ast.File {
	var out []*ast.File
	for _, p := range pkgs {
		out = append(out, p.Syntax...)
	}
	return out
}
