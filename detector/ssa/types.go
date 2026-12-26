package ssa

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/nilpoona/leakhound/config"
	"github.com/nilpoona/leakhound/detector"
)

// Rule ID constants for SSA-based findings
const (
	RuleIDSensitiveField          = "sensitive-field"
	RuleIDSensitiveStruct         = "sensitive-struct"
	RuleIDCrossPkgSensitiveReturn = "cross-pkg-sensitive-return"
	RuleIDCrossPkgSensitiveSink   = "cross-pkg-sensitive-sink"
)

// SensitiveSource represents the origin of sensitive data in SSA form.
// This is identical to detector.SensitiveSource but works with ssa.Value.
type SensitiveSource struct {
	// FieldName is the name of the sensitive struct field (e.g., "Password")
	FieldName string
	// TypeName is the name of the struct type containing the field (e.g., "User")
	TypeName string
	// Pos is the position where the sensitive data originates
	Pos token.Pos
	// FlowPath tracks how the sensitive data flows through the program
	FlowPath []string
	// WholeStruct is true when the value is an entire struct (or a container
	// of structs) with sensitive fields rather than one sensitive field.
	// FieldName is empty and TypeName names the struct.
	WholeStruct bool
	// CrossPkgCallee is the package path of the cross-package function whose
	// return value carries the data (empty otherwise). Such a value reaching
	// a log call is reported as LH0005.
	CrossPkgCallee string
}

// describe renders the source for finding messages.
func (s *SensitiveSource) describe() string {
	if s.WholeStruct {
		return "type '" + s.TypeName + "' with sensitive fields"
	}
	return "sensitive field \"" + s.TypeName + "." + s.FieldName + "\""
}

// SSAAnalyzer performs data flow analysis using SSA representation.
// Unlike the AST-based analyzer, SSA provides automatic flow-sensitivity
// because each assignment creates a new ssa.Value.
type SSAAnalyzer struct {
	// prog is the SSA program being analyzed
	prog *ssa.Program

	// sensitiveValues maps SSA values to their sensitivity information
	// Key: ssa.Value (each value is defined exactly once in SSA)
	// Value: SensitiveSource (origin of sensitivity)
	sensitiveValues map[ssa.Value]*SensitiveSource

	// sensitiveFields tracks which struct fields are tagged sensitive:"true"
	// This is shared with the AST-based FieldCollector
	sensitiveFields map[sensitiveField]bool

	// sensitiveFuncs tracks functions that return sensitive data, with the
	// source of the returned value (single-value returns)
	sensitiveFuncs map[*ssa.Function]*SensitiveSource

	// sensitiveFuncPos tracks specific return positions for multi-value returns
	// Key: sensitiveReturnKey{function, index}
	// Value: SensitiveSource for that return position
	sensitiveFuncPos map[sensitiveReturnKey]*SensitiveSource

	// sinkParams tracks parameters that are logged (directly or transitively)
	// Key: *ssa.Parameter
	// Value: true if the parameter flows into a logging call
	sinkParams map[*ssa.Parameter]bool

	// findings collects all detected sensitive data leaks
	findings []*Finding

	// fset is the file set for position information
	fset *token.FileSet

	// config holds custom logging targets from .leakhound.yaml (may be nil)
	config *config.Config

	// targets restricts which packages' functions are analyzed (nil: all)
	targets map[*ssa.Package]bool

	// reporting is set during the final pass that reports log calls
	reporting bool

	// exprIdx caches each function's syntax-to-value index (see classify.go)
	exprIdx map[*ssa.Function]*exprIndex

	// funcSet holds the functions in funcs, for isAnalyzed
	funcSet map[*ssa.Function]bool

	// funcs is every function with a body, in a deterministic order
	// (package-level functions, methods and closures); built by Analyze.
	funcs []*ssa.Function
}

// SetTargetPackages restricts the analysis to the functions of pkgs. The
// whole-program driver passes the packages it selected (the user's code and
// its non-standard-library dependencies): ssautil.AllPackages also builds
// every imported standard-library package, and analyzing those only makes
// their parameters look like sinks (fmt.Printf forwards to a log call).
// Without it, every package with function bodies is analyzed.
func (sa *SSAAnalyzer) SetTargetPackages(pkgs []*ssa.Package) {
	sa.targets = make(map[*ssa.Package]bool, len(pkgs))
	for _, p := range pkgs {
		if p != nil {
			sa.targets[p] = true
		}
	}
}

// SetConfig sets the .leakhound.yaml configuration, so custom logging
// targets are detected the same way as in the AST engine. Call it before
// Analyze.
func (sa *SSAAnalyzer) SetConfig(cfg *config.Config) {
	sa.config = cfg
}

// sensitiveField represents a struct field marked as sensitive.
type sensitiveField struct {
	typeName  string
	fieldName string
}

// sensitiveReturnKey identifies a specific return position of a function.
// Used to track multi-value returns like (string, error) where only position 0 is sensitive.
type sensitiveReturnKey struct {
	function *ssa.Function
	index    int
}

// NewSSAAnalyzer creates a new SSA-based data flow analyzer.
func NewSSAAnalyzer(prog *ssa.Program, fset *token.FileSet) *SSAAnalyzer {
	return &SSAAnalyzer{
		prog:             prog,
		sensitiveValues:  make(map[ssa.Value]*SensitiveSource),
		sensitiveFields:  make(map[sensitiveField]bool),
		sensitiveFuncs:   make(map[*ssa.Function]*SensitiveSource),
		sensitiveFuncPos: make(map[sensitiveReturnKey]*SensitiveSource),
		sinkParams:       make(map[*ssa.Parameter]bool),
		exprIdx:          make(map[*ssa.Function]*exprIndex),
		findings:         make([]*Finding, 0),
		fset:             fset,
	}
}

// IsSensitive checks if an SSA value is sensitive.
func (sa *SSAAnalyzer) IsSensitive(val ssa.Value) bool {
	_, ok := sa.sensitiveValues[val]
	return ok
}

// GetSource returns the sensitivity source for an SSA value.
func (sa *SSAAnalyzer) GetSource(val ssa.Value) *SensitiveSource {
	return sa.sensitiveValues[val]
}

// MarkSensitive marks an SSA value as sensitive with the given source. The
// first source wins: a value reached from several places (a parameter with
// several call sites) keeps one source, so the convergence iterations do not
// report the same leak again under a different rule ID.
func (sa *SSAAnalyzer) MarkSensitive(val ssa.Value, source *SensitiveSource) {
	if _, ok := sa.sensitiveValues[val]; ok {
		return
	}
	sa.sensitiveValues[val] = source
}

// Finding represents a detected sensitive data leak in SSA analysis.
// This will be converted to detector.Finding for reporting.
type Finding struct {
	// Pos is the position of the leak
	Pos token.Pos
	// Message describes the leak
	Message string
	// RuleID identifies the type of violation
	RuleID string
	// Source is the origin of the sensitive data
	Source *SensitiveSource
}

// GetFindings returns all detected findings.
func (sa *SSAAnalyzer) GetFindings() []*Finding {
	return sa.findings
}

// addFinding adds a new finding to the results. A position is reported at
// most once: one leak gets one finding, whatever rule a later iteration
// would pick.
func (sa *SSAAnalyzer) addFinding(pos token.Pos, message, ruleID string, source *SensitiveSource) {
	// Check for duplicate
	for _, existing := range sa.findings {
		if existing.Pos == pos {
			// Already reported this finding
			return
		}
	}

	sa.findings = append(sa.findings, &Finding{
		Pos:     pos,
		Message: message,
		RuleID:  ruleID,
		Source:  source,
	})
}

// DebugSensitiveFieldsCount returns the number of sensitive fields collected.
// This is for testing/debugging purposes only.
func (sa *SSAAnalyzer) DebugSensitiveFieldsCount() int {
	return len(sa.sensitiveFields)
}

// DebugSensitiveValuesCount returns the number of sensitive values tracked.
// This is for testing/debugging purposes only.
func (sa *SSAAnalyzer) DebugSensitiveValuesCount() int {
	return len(sa.sensitiveValues)
}

// DebugLogCallsCount counts how many log calls were detected.
// This is for testing/debugging purposes only.
func (sa *SSAAnalyzer) DebugLogCallsCount() int {
	count := 0
	for _, pkg := range sa.prog.AllPackages() {
		for _, member := range pkg.Members {
			if fn, ok := member.(*ssa.Function); ok && fn.Blocks != nil {
				for _, block := range fn.Blocks {
					for _, instr := range block.Instrs {
						if call, ok := instr.(*ssa.Call); ok {
							if sa.isLogCall(call) {
								count++
							}
						}
					}
				}
			}
		}
	}
	return count
}

// isLogCall checks if an SSA call is to a logging function. It uses the same
// type-based classification as the AST engine (detector.IsLogFunc).
func (sa *SSAAnalyzer) isLogCall(call *ssa.Call) bool {
	return detector.IsLogFunc(calleeFunc(call), sa.config)
}

// isValueWrapperCall reports whether call passes its arguments into the log
// output as-is (slog.String, slog.Any, fmt.Sprintf, configured target
// packages, ...), mirroring detector.IsValueWrapperFunc.
func (sa *SSAAnalyzer) isValueWrapperCall(call *ssa.Call) bool {
	return detector.IsValueWrapperFunc(calleeFunc(call), sa.config)
}

// calleeFunc returns the statically known callee's *types.Func, or nil for
// dynamic calls and synthetic functions.
func calleeFunc(call *ssa.Call) *types.Func {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil
	}
	if fn, ok := callee.Object().(*types.Func); ok {
		return fn
	}
	return nil
}
