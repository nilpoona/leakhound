package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// emitter writes everything leakhound says on stderr: messages, never
// results (findings go to stdout, see writeTextFinding). In text mode it is
// prose for humans; in JSON mode every line is a standalone JSON object
// (JSON Lines) distinguished by its "type" field:
//
//	note          supplementary information (counts, etc.)
//	warning       not a failure, but worth knowing (e.g. package load errors)
//	next_command  a suggested follow-up command, ready to run as-is
//	error         the failure that determined the exit code (always last)
type emitter interface {
	note(message string, fields map[string]any)
	warning(code, message string)
	nextCommand(description, command string)
	// progress reports what a long step is doing. Only shown to a human
	// watching a terminal; dropped for pipes, CI and JSON mode.
	progress(message string)
	error(e *cliError)
}

// newEmitter creates the stderr emitter. tty reports whether the original
// stderr is a terminal (it may be wrapped in a gatedWriter by then).
func newEmitter(format string, w io.Writer, tty bool) emitter {
	if format == formatJSON {
		return &jsonEmitter{w: w}
	}
	return &textEmitter{w: w, tty: tty}
}

// isTerminal reports whether w is a character device. Unlike for stdin
// (where /dev/null must not count as a TTY, see the agent CLI article), a
// false positive here only sends progress lines to /dev/null, so the
// dependency-free ModeCharDevice check is sufficient.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

type textEmitter struct {
	w           io.Writer
	tty         bool
	printedNext bool
}

func (t *textEmitter) progress(message string) {
	if t.tty {
		fmt.Fprintf(t.w, "%s\n", sanitize(message))
	}
}

// writeTextFinding writes one text-mode finding to stdout. Findings are
// leakhound's primary output, so they go to stdout (clig.dev) where they can
// be piped; summaries, hints and errors stay on stderr.
func writeTextFinding(w io.Writer, path string, line, col int, message, ruleID string) {
	fmt.Fprintf(w, "%s:%d:%d: %s [%s]\n", sanitize(path), line, col, sanitize(message), ruleID)
}

func (t *textEmitter) note(message string, _ map[string]any) {
	fmt.Fprintln(t.w, sanitize(message))
}

func (t *textEmitter) warning(_, message string) {
	fmt.Fprintf(t.w, "warning: %s\n", sanitize(message))
}

func (t *textEmitter) nextCommand(description, command string) {
	if !t.printedNext {
		fmt.Fprintln(t.w, "\nNext:")
		t.printedNext = true
	}
	fmt.Fprintf(t.w, "  %s\n    %s\n", sanitize(description), command)
}

func (t *textEmitter) error(e *cliError) {
	if e.Code == codeFindings {
		// The findings and summary have already been printed; repeating them
		// as an "error" would just be noise for humans.
		return
	}
	if e.ShowUsage {
		fmt.Fprint(t.w, shortUsageText)
	}
	fmt.Fprintf(t.w, "error: %s\n", sanitize(e.Message))
	if e.Hint != "" {
		fmt.Fprintf(t.w, "hint: %s\n", sanitize(e.Hint))
	}
}

type jsonEmitter struct {
	w io.Writer
}

func (j *jsonEmitter) write(v map[string]any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	j.w.Write(append(b, '\n'))
}

func (j *jsonEmitter) note(message string, fields map[string]any) {
	v := map[string]any{"type": "note", "message": message}
	for k, val := range fields {
		v[k] = val
	}
	j.write(v)
}

func (j *jsonEmitter) warning(code, message string) {
	j.write(map[string]any{"type": "warning", "code": code, "message": message})
}

func (j *jsonEmitter) progress(string) {}

func (j *jsonEmitter) nextCommand(description, command string) {
	j.write(map[string]any{"type": "next_command", "description": description, "command": command})
}

func (j *jsonEmitter) error(e *cliError) {
	v := map[string]any{"type": "error", "code": e.Code, "exit_code": e.ExitCode, "message": e.Message}
	if e.Hint != "" {
		v["hint"] = e.Hint
	}
	j.write(v)
}

// sanitize escapes control characters before text reaches a terminal.
// Finding messages embed identifiers and paths from the analyzed source,
// which must not be able to inject terminal escape sequences.
func sanitize(s string) string {
	if strings.IndexFunc(s, unicode.IsControl) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1])
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_./:=@%+,-]+$`)

// shellQuote quotes s for POSIX shells so that suggested commands can be
// copied and executed verbatim.
func shellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// gatedWriter forwards writes until it is closed, then drops them silently.
type gatedWriter struct {
	mu     sync.Mutex
	w      io.Writer
	closed bool
}

func (g *gatedWriter) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return len(p), nil
	}
	return g.w.Write(p)
}

func (g *gatedWriter) close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}
