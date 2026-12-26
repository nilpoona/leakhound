package ssa

import (
	"fmt"
	"go/token"
	"go/types"
	"sort"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/nilpoona/leakhound/detector"
)

// Analyze performs SSA-based data flow analysis to track sensitive values.
// This is the main entry point for SSA analysis.
func (sa *SSAAnalyzer) Analyze() {
	// Phase 1: Collect sensitive fields from struct definitions
	sa.collectSensitiveFields()
	sa.funcs = sa.collectFunctions()

	// Phase 2: Iterative data flow analysis
	// Repeat analysis until no new sensitive values or sink parameters are discovered
	const maxIterations = 5
	for iteration := 0; iteration < maxIterations; iteration++ {
		prevSensitiveCount := len(sa.sensitiveValues)
		prevSinkCount := len(sa.sinkParams)

		// Analyze all functions in the program
		for _, fn := range sa.funcs {
			sa.analyzeFunction(fn)
		}

		// Check if we discovered new sensitive values or sink parameters
		newSensitiveCount := len(sa.sensitiveValues)
		newSinkCount := len(sa.sinkParams)
		if newSensitiveCount == prevSensitiveCount && newSinkCount == prevSinkCount {
			// Converged - no new sensitive values or sinks discovered
			break
		}
	}

	// Phase 3: Report log calls, once, after the data flow has converged.
	// Reporting during the iterations would report a log call with what an
	// early iteration knew (u.Password inside id(u.Password) as LH0004) and
	// again with what a later one knows (id returns it: LH0002).
	sa.reporting = true
	for _, fn := range sa.funcs {
		sa.analyzeFunction(fn)
	}
	sa.reporting = false

	// Propagate sensitivity through function calls (placeholder)
	sa.propagateThroughCalls()

	// Phase 4: Detect LH0006 violations (sensitive args to sink parameters in cross-package calls)
	// This must happen after all sink parameters have been identified
	sa.detectCrossPackageSinkViolations()
}

// collectFunctions returns every function with a body in the target
// packages (see SetTargetPackages; all packages when unset): package-level
// functions, methods and the closures nested in them (pkg.Members alone
// holds only package-level functions). The order is fixed (by package path,
// then position, then name) so the analysis and its findings are
// deterministic.
func (sa *SSAAnalyzer) collectFunctions() []*ssa.Function {
	seen := make(map[*ssa.Function]bool)
	var funcs []*ssa.Function
	var add func(fn *ssa.Function)
	add = func(fn *ssa.Function) {
		if fn == nil || seen[fn] {
			return
		}
		seen[fn] = true
		if fn.Blocks != nil {
			funcs = append(funcs, fn)
		}
		for _, anon := range fn.AnonFuncs {
			add(anon)
		}
	}
	for _, pkg := range sa.prog.AllPackages() {
		if sa.targets != nil && !sa.targets[pkg] {
			continue
		}
		for _, member := range pkg.Members {
			switch m := member.(type) {
			case *ssa.Function:
				add(m)
			case *ssa.Type:
				// Methods declared on T and *T in this package
				for _, typ := range []types.Type{m.Type(), types.NewPointer(m.Type())} {
					mset := sa.prog.MethodSets.MethodSet(typ)
					for i := 0; i < mset.Len(); i++ {
						fn := sa.prog.MethodValue(mset.At(i))
						if fn != nil && fn.Synthetic == "" && fn.Pkg == pkg {
							add(fn)
						}
					}
				}
			}
		}
	}
	// Synthetic functions the target code calls (instance wrappers of
	// generic functions, bound-method and interface thunks) forward to a
	// real function. Analyze those that wrap target code, so taint flows
	// through them into the real body and back; ones wrapping code outside
	// the targets (cmp.Or, slices.Clone) are treated like any other
	// unanalyzed callee.
	for i := 0; i < len(funcs); i++ {
		for _, block := range funcs[i].Blocks {
			for _, instr := range block.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				if callee := call.Call.StaticCallee(); callee != nil && callee.Synthetic != "" && sa.wrapsTarget(callee) {
					add(callee)
				}
			}
		}
	}
	sort.Slice(funcs, func(i, j int) bool {
		a, b := funcs[i], funcs[j]
		if pa, pb := funcPkgPath(a), funcPkgPath(b); pa != pb {
			return pa < pb
		}
		if a.Pos() != b.Pos() {
			return a.Pos() < b.Pos()
		}
		return a.String() < b.String()
	})
	sa.funcSet = seen
	for fn := range seen {
		if fn.Blocks == nil {
			delete(seen, fn)
		}
	}
	return funcs
}

// wrapsTarget reports whether a synthetic function forwards to code in the
// target packages.
func (sa *SSAAnalyzer) wrapsTarget(fn *ssa.Function) bool {
	if fn.Blocks == nil {
		return false
	}
	pkg := funcPackage(fn)
	if pkg == nil {
		return false
	}
	return sa.targets == nil || sa.targets[pkg]
}

// funcPackage returns the package fn belongs to. Synthetic instantiation
// wrappers of generic functions have no package of their own; they belong to
// their origin's.
func funcPackage(fn *ssa.Function) *ssa.Package {
	if fn.Pkg != nil {
		return fn.Pkg
	}
	if origin := fn.Origin(); origin != nil {
		return origin.Pkg
	}
	return nil
}

// crossPkgCallee returns the callee's package path when a value returned by
// callee into caller crosses a package boundary (reported as LH0005 if it
// is logged), and "" otherwise. A whole struct handed back (a configured
// mylog.Field("u", u)) is still the struct being logged: LH0003, not LH0005.
func crossPkgCallee(caller, callee *ssa.Function, returned *SensitiveSource) string {
	if returned.WholeStruct {
		return ""
	}
	callerPkg, calleePkg := funcPackage(caller), funcPackage(callee)
	if callerPkg == nil || calleePkg == nil || callerPkg == calleePkg {
		return ""
	}
	return calleePkg.Pkg.Path()
}

// funcPkgPath is the package path used to order functions.
func funcPkgPath(fn *ssa.Function) string {
	if pkg := funcPackage(fn); pkg != nil {
		return pkg.Pkg.Path()
	}
	return ""
}

// collectSensitiveFields scans all types in the program for sensitive:"true" tags.
// This reuses the same logic as the AST-based FieldCollector.
func (sa *SSAAnalyzer) collectSensitiveFields() {
	for _, pkg := range sa.prog.AllPackages() {
		scope := pkg.Pkg.Scope()
		for _, name := range scope.Names() {
			obj := scope.Lookup(name)
			if typeName, ok := obj.(*types.TypeName); ok {
				if named, ok := typeName.Type().(*types.Named); ok {
					if structType, ok := named.Underlying().(*types.Struct); ok {
						sa.scanStructForSensitiveFields(named.Obj().Name(), structType)
					}
				}
			}
		}
	}
}

// scanStructForSensitiveFields checks each field in a struct for sensitive:"true" tag.
func (sa *SSAAnalyzer) scanStructForSensitiveFields(typeName string, structType *types.Struct) {
	for i := 0; i < structType.NumFields(); i++ {
		field := structType.Field(i)
		tag := structType.Tag(i)
		if hasSensitiveTag(tag) {
			key := sensitiveField{
				typeName:  typeName,
				fieldName: field.Name(),
			}
			sa.sensitiveFields[key] = true
		}
	}
}

// hasSensitiveTag checks if a struct tag contains sensitive:"true".
// This is identical to detector.HasSensitiveTag logic.
func hasSensitiveTag(tag string) bool {
	// Support both sensitive:"true" and sensitive:\"true\" formats
	return strings.Contains(tag, `sensitive:"true"`) ||
		strings.Contains(tag, `sensitive:\"true\"`)
}

// analyzeFunction performs data flow analysis on a single SSA function.
// This is where SSA's advantages become clear: each instruction explicitly
// shows value flow, making analysis more straightforward than AST traversal.
func (sa *SSAAnalyzer) analyzeFunction(fn *ssa.Function) {
	if fn.Blocks == nil {
		// External function with no body
		return
	}

	// Analyze each basic block
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			sa.analyzeInstruction(instr)
		}
	}
}

// analyzeInstruction analyzes a single SSA instruction for sensitive data flow.
func (sa *SSAAnalyzer) analyzeInstruction(instr ssa.Instruction) {
	switch instr := instr.(type) {
	case *ssa.FieldAddr:
		// Field access: &struct.field
		sa.analyzeFieldAddr(instr)
	case *ssa.Field:
		// Field extraction: struct.field (by value)
		sa.analyzeField(instr)
	case *ssa.UnOp:
		// Unary operation (dereference, address-of, etc.)
		sa.analyzeUnOp(instr)
	case *ssa.MakeInterface:
		// Interface conversion
		sa.analyzeMakeInterface(instr)
	case *ssa.ChangeType:
		sa.propagate(instr, instr.X)
	case *ssa.Convert:
		sa.propagate(instr, instr.X)
	case *ssa.ChangeInterface:
		sa.propagate(instr, instr.X)
	case *ssa.BinOp:
		// String concatenation ("pw=" + u.Password) keeps the value
		if instr.Op == token.ADD {
			sa.propagate(instr, instr.X)
			sa.propagate(instr, instr.Y)
		}
	case *ssa.Alloc:
		// Memory allocation (local variables, arrays)
		sa.analyzeAlloc(instr)
	case *ssa.Store:
		// Store to memory: *addr = val
		sa.analyzeStore(instr)
	case *ssa.IndexAddr:
		// Array/slice indexing: &arr[i]
		sa.analyzeIndexAddr(instr)
	case *ssa.Slice:
		// Slice operation: arr[:]
		sa.analyzeSlice(instr)
	case *ssa.Call:
		// Function call
		sa.analyzeCall(instr)
	case *ssa.Return:
		// Return statement
		sa.analyzeReturn(instr)
	case *ssa.Phi:
		// Phi node (control flow merge)
		sa.analyzePhi(instr)
	case *ssa.Extract:
		// Extract value from tuple (multi-value return)
		sa.analyzeExtract(instr)
	}
}

// analyzeFieldAddr handles field address operations (&struct.field).
// If the field is marked sensitive, the resulting pointer is marked sensitive.
func (sa *SSAAnalyzer) analyzeFieldAddr(instr *ssa.FieldAddr) {
	// Get the struct type
	ptrType, ok := instr.X.Type().(*types.Pointer)
	if !ok {
		return
	}
	structType, ok := ptrType.Elem().Underlying().(*types.Struct)
	if !ok {
		return
	}

	// Check if this field is sensitive
	field := structType.Field(instr.Field)
	if sa.isFieldSensitive(instr.X.Type(), field.Name()) {
		source := &SensitiveSource{
			FieldName: field.Name(),
			TypeName:  getTypeName(instr.X.Type()),
			Pos:       instr.Pos(),
			FlowPath:  []string{"field_addr"},
		}
		sa.MarkSensitive(instr, source)
	}
}

// analyzeField handles field extraction by value (struct.field).
func (sa *SSAAnalyzer) analyzeField(instr *ssa.Field) {
	structType, ok := instr.X.Type().Underlying().(*types.Struct)
	if !ok {
		return
	}

	field := structType.Field(instr.Field)
	if sa.isFieldSensitive(instr.X.Type(), field.Name()) {
		source := &SensitiveSource{
			FieldName: field.Name(),
			TypeName:  getTypeName(instr.X.Type()),
			Pos:       instr.Pos(),
			FlowPath:  []string{"field"},
		}
		sa.MarkSensitive(instr, source)
	}
}

// analyzeUnOp handles unary operations like dereference (*ptr) and address-of (&val).
// For dereference operations, propagate sensitivity from the pointer to the value.
func (sa *SSAAnalyzer) analyzeUnOp(instr *ssa.UnOp) {
	if instr.Op == token.MUL {
		// Dereference: *ptr
		// If the pointer is sensitive, the dereferenced value is also sensitive
		if source := sa.GetSource(instr.X); source != nil {
			sa.MarkSensitive(instr, source)
		}
	}
	// token.AND (&val) doesn't need special handling - if val is sensitive, &val should be too
	// but that's handled by the instruction that produces val
}

// analyzeMakeInterface handles interface conversions.
// If the underlying value is sensitive, the interface is also sensitive.
//
// Every argument of fmt, log and slog output functions (and of slog.Any,
// zap.Any, ...) is an interface, so this is also where a whole struct with
// sensitive fields (or a container of them) becomes a tracked value: it is
// reported as LH0003 if it reaches a log call, like in the AST engine.
func (sa *SSAAnalyzer) analyzeMakeInterface(instr *ssa.MakeInterface) {
	if source := sa.GetSource(instr.X); source != nil {
		// Wrapped value is sensitive, so the interface is also sensitive
		sa.MarkSensitive(instr, source)
		return
	}
	if sa.IsSensitive(instr) {
		return
	}
	if name, ok := detector.TypeContainsSensitiveStruct(instr.X.Type()); ok {
		sa.MarkSensitive(instr, &SensitiveSource{
			TypeName:    name,
			Pos:         instr.X.Pos(),
			FlowPath:    []string{"whole-struct"},
			WholeStruct: true,
		})
	}
}

// isAnalyzed reports whether fn's body is part of the analysis.
func (sa *SSAAnalyzer) isAnalyzed(fn *ssa.Function) bool {
	return sa.funcSet[fn]
}

// propagate marks dst sensitive when src is (type conversions and the like).
func (sa *SSAAnalyzer) propagate(dst, src ssa.Value) {
	if source := sa.GetSource(src); source != nil && !sa.IsSensitive(dst) {
		sa.MarkSensitive(dst, source)
	}
}

// analyzeAlloc handles memory allocation.
func (sa *SSAAnalyzer) analyzeAlloc(instr *ssa.Alloc) {
	// Alloc creates a pointer to newly allocated memory
	// No inherent sensitivity
}

// analyzeIndexAddr handles array/slice indexing (&arr[i]).
// Propagates sensitivity from the array to the element address.
func (sa *SSAAnalyzer) analyzeIndexAddr(instr *ssa.IndexAddr) {
	// If the array/slice is sensitive, the indexed address is also sensitive
	if source := sa.GetSource(instr.X); source != nil {
		sa.MarkSensitive(instr, source)
	}
}

// analyzeSlice handles slice operations (arr[:], arr[i:j]).
// If the underlying array contains sensitive data, the slice is also sensitive.
func (sa *SSAAnalyzer) analyzeSlice(instr *ssa.Slice) {
	// Check if the source array/slice is sensitive
	if source := sa.GetSource(instr.X); source != nil {
		sa.MarkSensitive(instr, source)
	}
}

// analyzeStore handles store instructions (*addr = val).
// If the stored value is sensitive, mark both the address and the underlying allocation.
func (sa *SSAAnalyzer) analyzeStore(instr *ssa.Store) {
	if source := sa.GetSource(instr.Val); source != nil {
		// The stored value is sensitive
		// Mark the address as sensitive
		sa.MarkSensitive(instr.Addr, source)

		// Also try to mark the underlying allocation
		// If Addr is from IndexAddr, mark the array
		if indexAddr, ok := instr.Addr.(*ssa.IndexAddr); ok {
			sa.MarkSensitive(indexAddr.X, source)
		}
	}
}

// analyzeCall handles function calls.
// This checks if the call is to a logging function and if any arguments are sensitive.
// For non-logging calls, it propagates sensitivity from arguments to parameters and
// checks if the callee returns sensitive data.
func (sa *SSAAnalyzer) analyzeCall(instr *ssa.Call) {
	// Check if this is a logging function call
	if sa.isLogCall(instr) {
		// Mark any parameter that flows into this log call as a sink
		for _, arg := range instr.Call.Args {
			sa.markSinkParameter(arg)
		}

		// Report sensitive arguments (final pass only). With debug info
		// (ssa.GlobalDebug), findings are classified from the syntax like
		// the AST engine's; otherwise by value, at the log call.
		reported := !sa.reporting || sa.reportLogCall(instr)
		for _, arg := range instr.Call.Args {
			if reported {
				break
			}
			if source := sa.GetSource(arg); source != nil {
				// Found sensitive data being logged!
				switch {
				case source.CrossPkgCallee != "":
					message := "cross-package function call returns " + source.describe() +
						" (callee in \"" + source.CrossPkgCallee + "\")"
					sa.addFinding(instr.Pos(), message, RuleIDCrossPkgSensitiveReturn, source)
				case source.WholeStruct:
					message := "logged value contains type '" + source.TypeName +
						"' with sensitive fields and should not be logged entirely"
					sa.addFinding(instr.Pos(), message, RuleIDSensitiveStruct, source)
				default:
					message := source.describe() + " is logged and should not be logged"
					sa.addFinding(instr.Pos(), message, RuleIDSensitiveField, source)
				}
			}
		}

		// Also mark function parameters as sinks if they flow into this log call
		// This handles variadic arguments and other indirect flows
		sa.markSinkParametersViaReferrers(instr)

		return
	}

	// A value wrapper (slog.String, slog.Any, fmt.Sprintf, ...) returns its
	// arguments embedded in a new value: the result is as sensitive as the
	// arguments. This applies only when its body is not analyzed (stdlib, a
	// configured logging library outside the module); a configured package
	// in the user's own module is analyzed through its bodies like any other
	// code, so Redact(u.Password) returning "***" is not sensitive.
	if sa.isValueWrapperCall(instr) && !sa.isAnalyzed(instr.Call.StaticCallee()) {
		for _, arg := range instr.Call.Args {
			if source := sa.GetSource(arg); source != nil {
				sa.propagate(instr, arg)
				break
			}
		}
		return
	}

	// Not a logging call - check for sensitive return values and parameter propagation
	callee := instr.Call.StaticCallee()
	if callee == nil {
		// Dynamic call (interface method, function pointer, etc.)
		// TODO: Handle dynamic calls in a later phase
		return
	}

	// A callee whose body is not analyzed (standard library, packages
	// outside the targets): assume a value derived from a sensitive field
	// stays sensitive (strings.ToUpper(u.Password)), like the AST engine.
	// A whole struct passed in is not assumed to come back out
	// (json.Marshal(u), DisplayName(u)): what gets logged is a new value.
	if !sa.isAnalyzed(callee) {
		for _, arg := range instr.Call.Args {
			if source := sa.GetSource(arg); source != nil && !source.WholeStruct {
				sa.propagate(instr, arg)
				break
			}
		}
		return
	}

	// Check if the callee returns sensitive data: the call result carries
	// the returned value's source. A cross-package return is marked so that
	// it is reported as LH0005 if (and only if) it reaches a log call.
	if returned := sa.sensitiveFuncs[callee]; returned != nil && !sa.IsSensitive(instr) {
		source := *returned
		source.Pos = instr.Pos()
		source.FlowPath = append(append([]string(nil), returned.FlowPath...), "function-return")
		source.CrossPkgCallee = crossPkgCallee(instr.Parent(), callee, returned)
		sa.MarkSensitive(instr, &source)
	}

	// The callee is analyzed (checked above), so propagate into its body.
	// LH0006 detection happens in a separate phase after all sinks are
	// identified.

	// Propagate sensitivity from arguments to parameters for same-package functions
	for i, arg := range instr.Call.Args {
		if source := sa.GetSource(arg); source != nil {
			// This argument is sensitive
			// Mark the corresponding parameter as sensitive
			if i < len(callee.Params) {
				param := callee.Params[i]
				sa.MarkSensitive(param, source)
			}
		}
	}

	// Backward propagation: if callee's parameter is a sink, trace back from argument
	// to mark caller's parameter as sink too (transitive sink propagation)
	for i, arg := range instr.Call.Args {
		if i < len(callee.Params) {
			calleeParam := callee.Params[i]
			if sa.sinkParams[calleeParam] {
				// The callee's parameter is a sink
				// Trace back from this argument to mark the caller's parameter as sink
				sa.markSinkParameter(arg)
			}
		}
	}
}

// isLogCall is now defined in types.go for reuse in debugging methods

// analyzeReturn handles return statements.
// If a returned value is sensitive, mark the function as returning sensitive data.
// For multi-value returns, track each position separately.
func (sa *SSAAnalyzer) analyzeReturn(instr *ssa.Return) {
	fn := instr.Parent()

	// For single-value returns, use the simple map
	if len(instr.Results) == 1 {
		if source := sa.GetSource(instr.Results[0]); source != nil && sa.sensitiveFuncs[fn] == nil {
			sa.sensitiveFuncs[fn] = source
		}
		return
	}

	// For multi-value returns, track each position separately
	for i, result := range instr.Results {
		if source := sa.GetSource(result); source != nil {
			key := sensitiveReturnKey{function: fn, index: i}
			sa.sensitiveFuncPos[key] = source
		}
	}
}

// analyzePhi handles phi nodes (control flow merge points).
// If any incoming edge is sensitive, the phi result is sensitive.
// This is where flow-sensitivity naturally emerges in SSA.
func (sa *SSAAnalyzer) analyzePhi(instr *ssa.Phi) {
	for _, edge := range instr.Edges {
		if source := sa.GetSource(edge); source != nil {
			// At least one incoming edge is sensitive
			// Phi result is sensitive
			sa.MarkSensitive(instr, source)
			return
		}
	}
}

// analyzeExtract handles tuple extraction (multi-value returns).
// SSA represents multi-value returns as tuples, and Extract extracts one value.
// Example: pw, err := f() becomes:
//
//	t0 = f()           (Call returns tuple)
//	t1 = Extract [0] t0  (extract position 0 -> pw)
//	t2 = Extract [1] t0  (extract position 1 -> err)
func (sa *SSAAnalyzer) analyzeExtract(instr *ssa.Extract) {
	// Get the tuple (usually a Call instruction)
	tuple := instr.Tuple

	// Check if this is extracting from a function call
	if call, ok := tuple.(*ssa.Call); ok {
		callee := call.Call.StaticCallee()
		if callee == nil {
			return
		}

		// Check if this specific return position is sensitive
		key := sensitiveReturnKey{function: callee, index: instr.Index}
		if returned, found := sa.sensitiveFuncPos[key]; found && !sa.IsSensitive(instr) {
			// This return position is sensitive
			source := *returned
			source.CrossPkgCallee = crossPkgCallee(instr.Parent(), callee, returned)
			sa.MarkSensitive(instr, &source)
		}
	}
}

// markSinkParameter traces an SSA value back to see if it originates from a parameter.
// If so, marks that parameter as a sink.
func (sa *SSAAnalyzer) markSinkParameter(val ssa.Value) {
	sa.traceSinkParameter(val, make(map[ssa.Value]bool))
}

// traceSinkParameter is markSinkParameter's walk. seen stops it on cycles:
// a variable reassigned in a loop (s = s[1:]) is a Phi that reaches itself.
func (sa *SSAAnalyzer) traceSinkParameter(val ssa.Value, seen map[ssa.Value]bool) {
	if val == nil || seen[val] {
		return
	}
	seen[val] = true

	// Direct parameter
	if param, ok := val.(*ssa.Parameter); ok {
		sa.sinkParams[param] = true
		return
	}

	// Check for values that wrap or derive from parameters
	switch v := val.(type) {
	case *ssa.UnOp:
		// Dereference or address-of operation
		sa.traceSinkParameter(v.X, seen)
	case *ssa.MakeInterface:
		// Interface conversion
		sa.traceSinkParameter(v.X, seen)
	case *ssa.ChangeType:
		// Type conversion
		sa.traceSinkParameter(v.X, seen)
	case *ssa.ChangeInterface:
		// Interface type change
		sa.traceSinkParameter(v.X, seen)
	case *ssa.Convert:
		// Type conversion
		sa.traceSinkParameter(v.X, seen)
	case *ssa.Phi:
		// Control flow merge - check all edges
		for _, edge := range v.Edges {
			sa.traceSinkParameter(edge, seen)
		}
	case *ssa.Extract:
		// Extract from tuple - check the tuple
		sa.traceSinkParameter(v.Tuple, seen)
	case *ssa.Slice:
		// Slice operation - check the underlying array/slice
		sa.traceSinkParameter(v.X, seen)
	case *ssa.MakeSlice:
		// Making a slice for variadic arguments - check the operands
		// Actually, MakeSlice doesn't have operands, the elements are added separately
		// We need to handle this differently
	case *ssa.IndexAddr:
		// Index address - check the array/slice
		sa.traceSinkParameter(v.X, seen)
	case *ssa.Index:
		// Index operation - check the array/slice
		sa.traceSinkParameter(v.X, seen)
	case *ssa.Lookup:
		// Map lookup - check the map
		sa.traceSinkParameter(v.X, seen)
	case *ssa.Field:
		// Field access - check the struct
		sa.traceSinkParameter(v.X, seen)
	case *ssa.FieldAddr:
		// Field address - check the struct pointer
		sa.traceSinkParameter(v.X, seen)
	case *ssa.Call:
		// A value wrapper (slog.String(k, param)) forwards its arguments.
		// An analyzed callee is handled through its own sink parameters.
		if sa.isValueWrapperCall(v) && !sa.isAnalyzed(v.Call.StaticCallee()) {
			for _, arg := range v.Call.Args {
				sa.traceSinkParameter(arg, seen)
			}
		}
	}
	// For other types (alloc, calls, etc.), we can't trace back to a parameter
}

// markSinkParametersViaReferrers marks function parameters as sinks if they
// flow into the given log call through any path (including variadic packing).
// This is a referrer-based approach that handles cases where markSinkParameter
// can't trace backwards through complex SSA constructs.
func (sa *SSAAnalyzer) markSinkParametersViaReferrers(logCall *ssa.Call) {
	fn := logCall.Parent()
	if fn == nil {
		return
	}

	// Get all parameters of the enclosing function
	params := fn.Params
	if len(params) == 0 {
		return
	}

	// Build a set of all values used by this log call (arguments)
	logArgs := make(map[ssa.Value]bool)
	for _, arg := range logCall.Call.Args {
		logArgs[arg] = true
	}

	// For each parameter, check if it (or values derived from it) flows into the log call
	for _, param := range params {
		if sa.paramFlowsToValues(param, logArgs) {
			sa.sinkParams[param] = true
		}
	}
}

// paramFlowsToValues checks if a parameter (or values derived from it) reaches
// any of the target values. Uses BFS through referrers.
func (sa *SSAAnalyzer) paramFlowsToValues(param *ssa.Parameter, targets map[ssa.Value]bool) bool {
	// BFS through referrers to see if param reaches any target
	visited := make(map[ssa.Value]bool)
	queue := []ssa.Value{param}
	visited[param] = true

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]

		// Check if this value is a target
		if targets[current] {
			return true
		}

		// Get referrers (instructions that use this value)
		refs := current.Referrers()
		if refs == nil {
			continue
		}

		for _, ref := range *refs {
			// If the referrer produces a new value, add it to the queue
			if val, ok := ref.(ssa.Value); ok {
				if !visited[val] {
					visited[val] = true
					queue = append(queue, val)
				}
			}

			// Special case: Store instruction stores a value into memory
			// We need to track values that derive from the stored location
			if store, ok := ref.(*ssa.Store); ok {
				// store.Addr is where the value is stored
				addr := store.Addr

				// If addr is an IndexAddr (e.g., &arr[i]), track the base array/slice
				if indexAddr, ok := addr.(*ssa.IndexAddr); ok {
					base := indexAddr.X
					if !visited[base] {
						visited[base] = true
						queue = append(queue, base)
					}
				}

				// Also track any values that reference this address
				if addrRefs := addr.Referrers(); addrRefs != nil {
					for _, addrRef := range *addrRefs {
						// Look for values derived from this address (e.g., Slice, Index)
						if derivedVal, ok := addrRef.(ssa.Value); ok {
							if !visited[derivedVal] {
								visited[derivedVal] = true
								queue = append(queue, derivedVal)
							}
						}
					}
				}
			}
		}
	}

	return false
}

// propagateThroughCalls propagates sensitivity through function calls.
// This will be implemented in a later phase.
func (sa *SSAAnalyzer) propagateThroughCalls() {
	// TODO: Implement in next phase
	// Use SSA's call graph for precise propagation
}

// detectCrossPackageSinkViolations scans all cross-package function calls
// to detect when sensitive arguments are passed to sink parameters (LH0006).
// This must run after all sink parameters have been identified.
func (sa *SSAAnalyzer) detectCrossPackageSinkViolations() {
	// Scan all functions in the program
	for _, fn := range sa.funcs {
		// Scan all call instructions in this function
		for _, block := range fn.Blocks {
			for _, instr := range block.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}

				// Get the called function
				callee := call.Call.StaticCallee()
				if callee == nil || funcPackage(callee) == nil {
					continue
				}

				// Check if this is a cross-package call
				callerPkg := funcPackage(call.Parent())
				if callerPkg == nil || callerPkg == funcPackage(callee) {
					// Same package or no package info - skip
					continue
				}

				// This is a cross-package call. With debug info, report at
				// each sensitive argument expression, like the AST engine.
				if args := sa.sinkArgs(call, callee); args != nil {
					for _, a := range args {
						source := sa.GetSource(a.value)
						if source == nil || !sa.sinkParams[a.param] {
							continue
						}
						name := callee.Name()
						if origin := callee.Origin(); origin != nil {
							name = origin.Name()
						}
						what := fmt.Sprintf("sensitive field %q", source.qualifiedField())
						if source.WholeStruct {
							what = fmt.Sprintf("type '%s' with sensitive fields", source.TypeName)
						}
						sa.addFinding(a.expr.Pos(), fmt.Sprintf(
							"%s is passed to cross-package function %q whose parameter %q is logged downstream",
							what, name, a.param.Name()), RuleIDCrossPkgSensitiveSink, source)
					}
					continue
				}

				// Check each argument for sensitivity + sink combination
				for i, arg := range call.Call.Args {
					source := sa.GetSource(arg)
					if source == nil {
						// Argument is not sensitive
						continue
					}

					// Check if the corresponding parameter is a sink
					if i >= len(callee.Params) {
						continue
					}
					param := callee.Params[i]
					if !sa.sinkParams[param] {
						// Parameter is not a sink
						continue
					}

					// Found LH0006: sensitive argument passed to sink parameter
					ruleID := RuleIDCrossPkgSensitiveSink
					message := source.describe() +
						" is passed to sink parameter in cross-package function (callee in \"" +
						funcPackage(callee).Pkg.Path() + "\")"
					pos := arg.Pos()
					if !pos.IsValid() {
						pos = call.Pos() // e.g. an Extract of f(two(u))
					}
					sa.addFinding(pos, message, ruleID, source)
				}
			}
		}
	}
}

// isFieldSensitive checks if a field is marked as sensitive.
func (sa *SSAAnalyzer) isFieldSensitive(typ types.Type, fieldName string) bool {
	typeName := getTypeName(typ)
	key := sensitiveField{
		typeName:  typeName,
		fieldName: fieldName,
	}
	return sa.sensitiveFields[key]
}

// getTypeName extracts the type name from a types.Type.
func getTypeName(typ types.Type) string {
	// Handle pointer types
	if ptr, ok := typ.(*types.Pointer); ok {
		typ = ptr.Elem()
	}

	// Get named type
	if named, ok := typ.(*types.Named); ok {
		return named.Obj().Name()
	}

	return ""
}
