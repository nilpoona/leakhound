package main

import (
	"log/slog"
)

type User struct {
	Name     string
	Password string `sensitive:"true"`
}

// --- Suppressed: no diagnostic expected ---

func testSuppressedStructByRuleID() {
	u := User{Password: "secret"}
	slog.Info("user", u) //noleak:LH0003
}

func testSuppressedFieldByRuleID() {
	u := User{Password: "secret"}
	slog.Info("user", u.Password) //noleak:LH0004
}

func testSuppressedByAll() {
	u := User{Password: "secret"}
	slog.Info("user", u) //noleak:all
}

func testSuppressedWithTrailingText() {
	u := User{Password: "secret"}
	slog.Info("user", u) //noleak:LH0003 intentionally safe: MaskedUser applied upstream
}

func testSuppressedPrecedingLine() {
	u := User{Password: "secret"}
	//noleak:LH0003
	slog.Info("user", u)
}

func testSuppressedPrecedingLineAll() {
	u := User{Password: "secret"}
	//noleak:all
	slog.Info("user", u.Password)
}

// Findings are reported at the argument; a directive above (or on the
// first line of) a multi-line call still applies to the whole call.
func testSuppressedAboveMultiLineCall() {
	u := User{Password: "secret"}
	//noleak:LH0003
	slog.Info(
		"user",
		u,
	)
}

func testSuppressedOnFirstLineOfMultiLineCall() {
	u := User{Password: "secret"}
	slog.Info( //noleak:LH0004
		"user",
		u.Password,
	)
}

func testSuppressedAboveMultiLineCallArgument() {
	u := User{Password: "secret"}
	slog.Info(
		"user",
		//noleak:LH0003
		u,
	)
}

// --- Not suppressed: diagnostics expected ---

func testStructNotSuppressed() {
	u := User{Password: "secret"}
	slog.Info("user", u) // want `struct 'User' contains sensitive fields`
}

func testFieldNotSuppressed() {
	u := User{Password: "secret"}
	slog.Info("user", u.Password) // want `sensitive field 'User.Password'`
}

func testWrongRuleIDNotSuppressed() {
	u := User{Password: "secret"}
	// LH0003 suppresses struct-logging; direct field access (LH0004) still fires
	slog.Info("user", u.Password) // want `sensitive field 'User.Password'`
}

func testTwoLinesAboveNotSuppressed() {
	//noleak:LH0003
	u := User{Password: "secret"}
	slog.Info("user", u) // want `struct 'User' contains sensitive fields`
}

func testMultiLineCallWrongRuleIDNotSuppressed() {
	u := User{Password: "secret"}
	//noleak:LH0003
	slog.Info(
		"user",
		u.Password, // want `sensitive field 'User.Password'`
	)
}

// A directive above an if statement belongs to the if, not to the log calls
// in its body.
func testAboveIfDoesNotReachBody(ok bool) {
	u := User{Password: "secret"}
	//noleak:LH0003
	if ok {
		slog.Info("user", u) // want `struct 'User' contains sensitive fields`
	}
}

// Same for a multi-line call nested in the body.
func testAboveIfDoesNotReachMultiLineCallInBody(ok bool) {
	u := User{Password: "secret"}
	//noleak:LH0003
	if ok {
		slog.Info(
			"user",
			u, // want `struct 'User' contains sensitive fields`
		)
	}
}

func testTwoLinesAboveMultiLineCallNotSuppressed() {
	u := User{Password: "secret"}
	//noleak:LH0003

	slog.Info(
		"user",
		u, // want `struct 'User' contains sensitive fields`
	)
}

// A trailing directive belongs to its own statement: it must not reach a
// multi-line call that starts on the next line.
func testTrailingDirectiveDoesNotReachNextMultiLineCall() {
	u := User{Password: "secret"}
	slog.Info("t", u.Password) //noleak:LH0004
	slog.Info(
		"user",
		u.Password, // want `sensitive field 'User.Password'`
	)
}

// The same for a one-line call: the previous line's trailing directive is
// for the call on that line.
func testTrailingDirectiveDoesNotReachNextLine() {
	u := User{Password: "secret"}
	slog.Info("t", u.Password)    //noleak:LH0004
	slog.Info("user", u.Password) // want `sensitive field 'User.Password'`
}

func main() {}
