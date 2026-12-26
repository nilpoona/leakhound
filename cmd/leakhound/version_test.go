package main

import (
	"runtime/debug"
	"testing"
)

func TestVersionFromBuildInfo(t *testing.T) {
	tests := []struct {
		name string
		info *debug.BuildInfo
		ok   bool
		want string
	}{
		{"go install @version", &debug.BuildInfo{Main: debug.Module{Version: "v1.4.0"}}, true, "1.4.0"},
		{"pseudo-version", &debug.BuildInfo{Main: debug.Module{Version: "v1.4.1-0.20261226000000-abcdef123456"}}, true, "1.4.1-0.20261226000000-abcdef123456"},
		{"local build", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, true, ""},
		{"empty", &debug.BuildInfo{}, true, ""},
		{"no build info", nil, false, ""},
	}
	for _, tt := range tests {
		if got := versionFromBuildInfo(tt.info, tt.ok); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}
