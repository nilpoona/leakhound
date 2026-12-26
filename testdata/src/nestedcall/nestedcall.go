package nestedcall

import (
	"fmt"
	"log/slog"
	"strings"
)

type User struct {
	Name     string
	Password string `sensitive:"true"`
}

// Accessors and helpers take the whole struct but return a new value; only
// that return value is logged, so passing the struct in is not a leak.
func DisplayName(u User) string { return strings.ToUpper(u.Name) }

func ID(u *User) int { return len(u.Name) }

func notWrappers(u User) {
	slog.Info("user", "name", DisplayName(u)) // no finding: the struct is not logged
	slog.Info("user", "id", ID(&u))           // no finding: pointer to the struct is not logged
	fmt.Println("users:", len([]User{u}))     // no finding: builtin result is an int
	slog.Info("user", "name", strings.ToUpper(DisplayName(u)))
}

// Wrappers embed their arguments into the log output as-is, so the whole
// struct is still reported.
func wrappers(u User, logger *slog.Logger) {
	slog.Info("user", slog.Any("u", u))           // want "struct 'User' contains sensitive fields and should not be logged entirely"
	slog.Info("user", slog.Group("g", "u", u))    // want "struct 'User' contains sensitive fields and should not be logged entirely"
	slog.Info("user", "u", fmt.Sprintf("%+v", u)) // want "struct 'User' contains sensitive fields and should not be logged entirely"
	slog.Info("user", "u", any(u))                // want "struct 'User' contains sensitive fields and should not be logged entirely"
	// KNOWN LIMITATION (pre-existing): attributes added via logger.With(...) sit on the
	// receiver side of the log call, which is not inspected, so this is not reported.
	logger.With("u", u).Info("user")
	slog.Info("user", "u", DisplayName(User{}), slog.Any("u", u)) // want "struct 'User' contains sensitive fields and should not be logged entirely"
}

// A sensitive field passed into a transform is still reported: the derived
// value is likely still sensitive.
func fieldsThroughCalls(u User) {
	slog.Info("user", "pw", strings.ToUpper(u.Password)) // want "sensitive field 'User.Password' should not be logged"
}
