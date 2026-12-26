package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/nilpoona/leakhound/config"
)

// knownFlags lists the long flag names, for "did you mean" suggestions.
var knownFlags = []string{"format", "config", "engine", "ssa", "single-package", "version", "help"}

// flagError turns a flag package error into a usage_error. For an unknown
// flag it suggests the closest known flag, but never applies the correction
// (clig.dev: suggest, don't silently run the corrected command).
func flagError(err error) *cliError {
	hint := "Run 'leakhound --help' for usage."
	const prefix = "flag provided but not defined: "
	if msg := err.Error(); strings.HasPrefix(msg, prefix) {
		name := strings.TrimLeft(strings.TrimPrefix(msg, prefix), "-")
		if s := suggest(name, knownFlags); s != "" {
			hint = fmt.Sprintf("Did you mean --%s? %s", s, hint)
		}
	}
	return usageError(hint, "%v", err)
}

// suggest returns the candidate closest to s, or "" if none is within an
// edit distance of 2 (or s is an exact match).
func suggest(s string, candidates []string) string {
	best, bestDist := "", 3
	for _, c := range candidates {
		if d := editDistance(strings.ToLower(s), c); d > 0 && d < bestDist {
			best, bestDist = c, d
		}
	}
	return best
}

// editDistance is the Levenshtein distance between a and b.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// configInUse returns the config file the run actually reads: the --config
// path, or the default file when it exists. "" means no config file.
func configInUse(flagPath string) string {
	if flagPath != "" {
		return flagPath
	}
	// Mirrors config.LoadConfig: only a missing default file means "none".
	if _, err := os.Stat(config.DefaultConfigFile); errors.Is(err, os.ErrNotExist) {
		return ""
	}
	return config.DefaultConfigFile
}
