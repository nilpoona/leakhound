package ssa

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/nilpoona/leakhound/detector"
)

// Rule IDs that only appear once findings are classified from syntax.
const (
	RuleIDSensitiveVar  = "sensitive-var"
	RuleIDSensitiveCall = "sensitive-call"
)

// exprIndex links a function's syntax to its SSA values, from the DebugRef
// instructions that the builder emits in ssa.GlobalDebug mode.
type exprIndex struct {
	calls  map[*ssa.Call]*ast.CallExpr
	values map[ast.Expr]ssa.Value
}

// index returns fn's exprIndex, or nil when fn has no DebugRefs (the program
// was not built with ssa.GlobalDebug).
func (sa *SSAAnalyzer) index(fn *ssa.Function) *exprIndex {
	if idx, ok := sa.exprIdx[fn]; ok {
		return idx
	}
	idx := &exprIndex{
		calls:  make(map[*ssa.Call]*ast.CallExpr),
		values: make(map[ast.Expr]ssa.Value),
	}
	found := false
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			ref, ok := instr.(*ssa.DebugRef)
			if !ok {
				continue
			}
			found = true
			if ref.IsAddr {
				continue
			}
			expr := ast.Unparen(ref.Expr)
			idx.values[expr] = ref.X
			if call, ok := ref.X.(*ssa.Call); ok {
				if ce, ok := expr.(*ast.CallExpr); ok {
					idx.calls[call] = ce
				}
			}
		}
	}
	if !found {
		idx = nil
	}
	sa.exprIdx[fn] = idx
	return idx
}

// reportLogCall reports the sensitive arguments of a log call the way the
// AST engine does (detector.Detector.checkArg): by the shape of each
// argument expression, at the argument's position, with the AST engine's
// rule IDs and messages. Whether an expression is sensitive comes from the
// SSA data flow, so flow-sensitivity is kept. It returns false when the
// call's syntax is unknown, and the caller falls back to value-based
// reporting.
func (sa *SSAAnalyzer) reportLogCall(instr *ssa.Call) bool {
	idx := sa.index(instr.Parent())
	if idx == nil {
		return false
	}
	call := idx.calls[instr]
	if call == nil || spreadsTuple(idx, call) {
		// f(two(u)) passes a multi-value result: its parts reach the call
		// as separate values that no argument expression stands for, so
		// report by value instead.
		return false
	}
	for _, arg := range call.Args {
		if !sa.checkArgExpr(idx, arg, true) {
			sa.reportByTaint(idx, arg)
		}
	}
	// The receiver of a method call (logger.With("u", u).Info(...)) is
	// logged too. The AST engine does not inspect it; report what the data
	// flow proves.
	if instr.Call.Signature().Recv() != nil {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			sa.reportByTaint(idx, sel.X)
		}
	}
	return true
}

// checkArgExpr mirrors detector.Detector.checkArg. wholeValueLogged is false
// for arguments of a nested call that does not embed them as-is. It reports
// what it finds and returns whether it found anything.
func (sa *SSAAnalyzer) checkArgExpr(idx *exprIndex, arg ast.Expr, wholeValueLogged bool) bool {
	arg = ast.Unparen(arg)
	val := idx.values[arg]
	source := sa.GetSource(val)

	// A variable holding a sensitive value
	if ident, ok := arg.(*ast.Ident); ok && source != nil && !source.WholeStruct {
		sa.addFinding(arg.Pos(), fmt.Sprintf(
			"variable %q contains sensitive field %q (tagged with sensitive:\"true\")",
			ident.Name, source.qualifiedField()), RuleIDSensitiveVar, source)
		return true
	}

	// A call to a function that returns a sensitive value
	if call, ok := val.(*ssa.Call); ok && source != nil && !source.WholeStruct {
		if callee := call.Call.StaticCallee(); callee != nil && sa.returnsSensitive(callee) {
			if source.CrossPkgCallee != "" {
				sa.addFinding(arg.Pos(), fmt.Sprintf(
					"cross-package function call returns sensitive field %q (callee in %q)",
					source.qualifiedField(), source.CrossPkgCallee), RuleIDCrossPkgSensitiveReturn, source)
			} else {
				sa.addFinding(arg.Pos(), fmt.Sprintf(
					"function call returns sensitive field %q (tagged with sensitive:\"true\")",
					source.qualifiedField()), RuleIDSensitiveCall, source)
			}
			return true
		}
	}

	// A whole struct with sensitive fields, or a container of them
	if wholeValueLogged && val != nil {
		if name, ok := detector.TypeContainsSensitiveStruct(val.Type()); ok {
			typ := val.Type()
			if ptr, ok := typ.(*types.Pointer); ok {
				typ = ptr.Elem()
			}
			msg := fmt.Sprintf("logged value contains type '%s' with sensitive fields and should not be logged entirely", name)
			if named, ok := typ.(*types.Named); ok && named.Obj().Name() == name {
				if _, isStruct := named.Underlying().(*types.Struct); isStruct {
					msg = fmt.Sprintf("struct '%s' contains sensitive fields and should not be logged entirely", name)
				}
			}
			sa.addFinding(arg.Pos(), msg, RuleIDSensitiveStruct, &SensitiveSource{TypeName: name, WholeStruct: true})
			return true
		}
	}

	// Field accesses within the argument, including nested calls
	found := false
	ast.Inspect(arg, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.UnaryExpr:
			// &u.Password: the builder records the address only for the
			// & expression, so check the selector through it.
			if sel, ok := ast.Unparen(node.X).(*ast.SelectorExpr); ok && node.Op == token.AND {
				if _, known := idx.values[sel]; !known {
					if src := sa.GetSource(idx.values[node]); src != nil && !src.WholeStruct && src.FieldName == sel.Sel.Name {
						sa.addFinding(sel.Pos(), fmt.Sprintf(
							"sensitive field '%s.%s' should not be logged (tagged with sensitive:\"true\")",
							src.TypeName, src.FieldName), RuleIDSensitiveField, src)
						found = true
						return false
					}
				}
			}
		case *ast.SelectorExpr:
			if src := sa.GetSource(idx.values[node]); src != nil && !src.WholeStruct && src.FieldName == node.Sel.Name {
				sa.addFinding(node.Pos(), fmt.Sprintf(
					"sensitive field '%s.%s' should not be logged (tagged with sensitive:\"true\")",
					src.TypeName, src.FieldName), RuleIDSensitiveField, src)
				found = true
				return false
			}
		case *ast.CallExpr:
			passThrough := sa.isPassThrough(idx, node)
			// The AST engine checks the arguments of every nested call. Do
			// so only when the call embeds them (pass-through) or the data
			// flow says its result is still sensitive: redact(u.Password)
			// or len(...) returns a clean value.
			if !passThrough && sa.GetSource(idx.values[node]) == nil {
				return false
			}
			for _, callArg := range node.Args {
				if sa.checkArgExpr(idx, callArg, passThrough) {
					found = true
				}
			}
			return false
		}
		return true
	})
	return found
}

// reportByTaint reports an expression that the data flow marks sensitive
// but whose shape matched none of the AST engine's cases (e.g. the receiver
// built by logger.With). Nothing is reported for clean expressions.
func (sa *SSAAnalyzer) reportByTaint(idx *exprIndex, expr ast.Expr) {
	expr = ast.Unparen(expr)
	source := sa.GetSource(idx.values[expr])
	if source == nil {
		return
	}
	switch {
	case source.WholeStruct:
		sa.addFinding(expr.Pos(), fmt.Sprintf(
			"logged value contains type '%s' with sensitive fields and should not be logged entirely",
			source.TypeName), RuleIDSensitiveStruct, source)
	case source.CrossPkgCallee != "":
		sa.addFinding(expr.Pos(), fmt.Sprintf(
			"cross-package function call returns sensitive field %q (callee in %q)",
			source.qualifiedField(), source.CrossPkgCallee), RuleIDCrossPkgSensitiveReturn, source)
	default:
		sa.addFinding(expr.Pos(), fmt.Sprintf(
			"sensitive field '%s.%s' should not be logged (tagged with sensitive:\"true\")",
			source.TypeName, source.FieldName), RuleIDSensitiveField, source)
	}
}

// isPassThrough reports whether a nested call embeds its arguments into the
// log as-is: a type conversion, or a value wrapper (detector.IsValueWrapperFunc,
// which includes configured target packages, as in the AST engine). This only
// decides how arguments are classified; taint propagation through analyzed
// bodies is separate (see analyzeCall).
func (sa *SSAAnalyzer) isPassThrough(idx *exprIndex, call *ast.CallExpr) bool {
	switch v := idx.values[call].(type) {
	case *ssa.Call:
		return sa.isValueWrapperCall(v)
	case nil:
		return false
	default:
		// No call instruction: a conversion (MakeInterface, Convert, ...)
		return true
	}
}

// returnsSensitive reports whether callee's return value was found sensitive
// (single-value returns).
func (sa *SSAAnalyzer) returnsSensitive(callee *ssa.Function) bool {
	return sa.sensitiveFuncs[callee] != nil
}

// sinkArgs maps the syntax arguments of a call to the callee's SSA
// parameters, for LH0006 reporting at the argument (as the AST engine does).
// It returns nil when the syntax is unknown.
func (sa *SSAAnalyzer) sinkArgs(call *ssa.Call, callee *ssa.Function) []sinkArg {
	idx := sa.index(call.Parent())
	if idx == nil {
		return nil
	}
	ce := idx.calls[call]
	if ce == nil || spreadsTuple(idx, ce) {
		return nil
	}
	offset := 0
	if call.Call.Signature().Recv() != nil && len(callee.Params) > len(ce.Args) {
		offset = 1 // the receiver is the callee's first parameter
	}
	variadic := callee.Signature.Variadic() && ce.Ellipsis == token.NoPos
	var out []sinkArg
	for i, arg := range ce.Args {
		p := i + offset
		if p >= len(callee.Params) {
			if !variadic || len(callee.Params) == 0 {
				break
			}
			p = len(callee.Params) - 1
		}
		if variadic && p >= len(callee.Params)-1 {
			p = len(callee.Params) - 1
		}
		out = append(out, sinkArg{expr: ast.Unparen(arg), value: idx.values[ast.Unparen(arg)], param: callee.Params[p]})
	}
	return out
}

// spreadsTuple reports whether call's only argument is a multi-value result
// (f(two(u))).
func spreadsTuple(idx *exprIndex, call *ast.CallExpr) bool {
	if len(call.Args) != 1 {
		return false
	}
	v := idx.values[ast.Unparen(call.Args[0])]
	if v == nil {
		return false
	}
	_, ok := v.Type().(*types.Tuple)
	return ok
}

type sinkArg struct {
	expr  ast.Expr
	value ssa.Value
	param *ssa.Parameter
}

// qualifiedField renders "Type.Field", as the AST engine's messages do.
func (s *SensitiveSource) qualifiedField() string {
	return s.TypeName + "." + s.FieldName
}
