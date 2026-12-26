package detector

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/nilpoona/leakhound/config"
)

// SuppressionFilter applies suppression rules to findings.
// It supports inline comments (//noleak:LH0001, //noleak:all)
// and config-level rule suppression.
//
// Inline comment placement: a //noleak directive is matched against the
// finding if it is
//   - on the SAME LINE as the finding, or on the first line of the statement
//     that contains it (a trailing comment), or
//   - ALONE on the line IMMEDIATELY PRECEDING either of those lines (a
//     standalone comment).
//
// Findings are reported at the offending argument, so the statement rule is
// what lets a directive above a multi-line call suppress a finding on one of
// its later lines:
//
//	//noleak:LH0003
//	slog.Info(
//		"user",
//		"user", u, // reported here
//	)
//
// The statement is the innermost one containing the finding, so a directive
// above an if or for statement does not reach the log calls in its body. A
// trailing directive on the previous line belongs to the code on that line,
// not to the next statement. Comments two or more lines above are NOT
// matched.
type SuppressionFilter struct {
	// index maps filename → line → the directives on that line
	index map[string]map[int][]directive
	// stmts holds the statements of each file (blocks excluded)
	stmts map[*token.File][]ast.Node
}

type directive struct {
	rule       string // SARIF rule ID or "all"
	standalone bool   // no code before it on its line
}

// Build scans AST file comments to build the suppression index.
// Must be called before Apply.
func (sf *SuppressionFilter) Build(files []*ast.File, fset *token.FileSet) {
	sf.index = make(map[string]map[int][]directive)
	sf.stmts = make(map[*token.File][]ast.Node)
	for _, file := range files {
		tf := fset.File(file.Pos())
		// firstCode records, per line, the earliest position of code on it,
		// to tell a standalone directive from a trailing one. Every token
		// is the start or the end of some node, except punctuation such as
		// a comma, which always follows a node on the same line.
		firstCode := make(map[token.Position]token.Pos)
		note := func(p token.Pos) {
			if !p.IsValid() {
				return
			}
			pos := fset.Position(p)
			key := token.Position{Filename: pos.Filename, Line: pos.Line}
			if cur, ok := firstCode[key]; !ok || p < cur {
				firstCode[key] = p
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n.(type) {
			case nil, *ast.File, *ast.Comment, *ast.CommentGroup:
				return true
			}
			note(n.Pos())
			note(n.End() - 1)
			stmt, ok := n.(ast.Stmt)
			if !ok {
				return true
			}
			if _, block := stmt.(*ast.BlockStmt); block {
				return true // a block's preceding line says nothing about its contents
			}
			if tf != nil {
				sf.stmts[tf] = append(sf.stmts[tf], stmt)
			}
			return true
		})
		for _, cg := range file.Comments {
			for _, c := range cg.List {
				rule, ok := parseNoleak(c.Text)
				if !ok {
					continue
				}
				pos := fset.Position(c.Pos())
				first, hasCode := firstCode[token.Position{Filename: pos.Filename, Line: pos.Line}]
				d := directive{rule: rule, standalone: !hasCode || first > c.Pos()}
				if sf.index[pos.Filename] == nil {
					sf.index[pos.Filename] = make(map[int][]directive)
				}
				sf.index[pos.Filename][pos.Line] = append(sf.index[pos.Filename][pos.Line], d)
			}
		}
	}
}

// Apply marks findings as Suppressed based on inline comments and config rules.
// Returns the same slice with Suppressed fields updated.
func (sf *SuppressionFilter) Apply(findings []Finding, fset *token.FileSet, cfg *config.Config) []Finding {
	configSuppressed := make(map[string]bool, len(cfg.Suppress.Rules))
	for _, r := range cfg.Suppress.Rules {
		configSuppressed[r] = true
	}

	for i := range findings {
		sarifID := findings[i].SARIFRuleID()

		if configSuppressed[sarifID] {
			findings[i].Suppressed = true
			findings[i].SuppressionKind = "external"
			continue
		}

		pos := fset.Position(findings[i].Pos)
		// Lines whose directives apply: trailing ones on the anchor lines,
		// standalone ones on the line before each anchor.
		anchors := []token.Position{pos}
		if start, ok := sf.statementStart(findings[i].Pos, fset); ok && (start.Filename != pos.Filename || start.Line != pos.Line) {
			anchors = append(anchors, start)
		}
		if sf.matches(anchors, sarifID) {
			findings[i].Suppressed = true
			findings[i].SuppressionKind = "inSource"
		}
	}

	return findings
}

// matches reports whether a directive for rule (or "all") is on an anchor
// line, or alone on the line before one.
func (sf *SuppressionFilter) matches(anchors []token.Position, rule string) bool {
	for _, a := range anchors {
		for _, d := range sf.index[a.Filename][a.Line] {
			if d.rule == "all" || d.rule == rule {
				return true
			}
		}
		for _, d := range sf.index[a.Filename][a.Line-1] {
			if d.standalone && (d.rule == "all" || d.rule == rule) {
				return true
			}
		}
	}
	return false
}

// statementStart returns the position of the innermost statement containing
// pos. All statements are candidates, not only multi-line ones: a one-line
// log call inside a multi-line if must resolve to itself, not to the if.
// The position goes through fset.Position like the directive index, so
// //line directives map both the same way; the file name is part of it.
func (sf *SuppressionFilter) statementStart(pos token.Pos, fset *token.FileSet) (token.Position, bool) {
	tf := fset.File(pos)
	if tf == nil {
		return token.Position{}, false
	}
	var innermost ast.Node
	for _, stmt := range sf.stmts[tf] {
		if stmt.Pos() <= pos && pos < stmt.End() &&
			(innermost == nil || stmt.End()-stmt.Pos() < innermost.End()-innermost.Pos()) {
			innermost = stmt
		}
	}
	if innermost == nil {
		return token.Position{}, false
	}
	return fset.Position(innermost.Pos()), true
}

// parseNoleak parses a //noleak:RULE_ID comment.
// Returns the rule ID and true if the comment is a valid noleak directive.
// Only //noleak: (no leading space after //) is accepted.
// Any text after the rule ID (separated by whitespace) is ignored,
// allowing //noleak:LH0001 with an explanatory tail.
func parseNoleak(text string) (string, bool) {
	const prefix = "//noleak:"
	if !strings.HasPrefix(text, prefix) {
		return "", false
	}
	rest := text[len(prefix):]
	// Trim at first whitespace — ignore any trailing explanation text
	if idx := strings.IndexAny(rest, " \t"); idx >= 0 {
		rest = rest[:idx]
	}
	if rest == "" {
		return "", false
	}
	return rest, true
}
