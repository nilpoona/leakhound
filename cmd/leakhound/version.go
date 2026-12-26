package main

import (
	"runtime/debug"
	"strings"

	"github.com/nilpoona/leakhound/reporter/sarif"
)

func init() {
	if sarif.Version == "dev" {
		info, ok := debug.ReadBuildInfo()
		if v := versionFromBuildInfo(info, ok); v != "" {
			sarif.Version = v
		}
	}
}

// versionFromBuildInfo returns the module version recorded by
// `go install github.com/nilpoona/leakhound/cmd/leakhound@vX.Y.Z`, without the
// leading "v" so it matches GoReleaser's {{.Version}}. It returns "" for
// local builds, whose main module version is "(devel)" or empty.
func versionFromBuildInfo(info *debug.BuildInfo, ok bool) string {
	if !ok || info == nil {
		return ""
	}
	v := info.Main.Version
	if v == "" || v == "(devel)" {
		return ""
	}
	return strings.TrimPrefix(v, "v")
}
