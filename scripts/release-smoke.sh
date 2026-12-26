#!/usr/bin/env bash
# release-smoke.sh BINARY
#
# Checks a release build of leakhound under the Go toolchain on PATH:
#   - --version reports a real version, and the build is not marked dirty
#   - it analyzes testdata/crosspkgflow cleanly: exit 3, 7 findings, and no
#     package load errors
#
# v1.5.0's binaries were built with Go 1.26 and could not load the Go 1.27
# standard library, so every run exited 5 with no findings. Unit tests run
# with `go test` never see this: the test binary always matches the
# toolchain.
#
# Set RELEASE_SMOKE_ALLOW_DIRTY=1 to skip the dirty check when trying it on a
# local build with uncommitted changes. CI never sets it.
set -euo pipefail

bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
root=$(cd "$(dirname "$0")/.." && pwd)
fail() { echo "release-smoke: $*" >&2; exit 1; }

echo "binary: $(go version "$bin" | cut -d' ' -f2-)  toolchain: $(go env GOVERSION)"

version=$("$bin" --version)
echo "$version"
[[ $version == "leakhound dev" ]] && fail "--version is 'dev': the release version was not injected"
if [[ -z ${RELEASE_SMOKE_ALLOW_DIRTY:-} ]] && go version -m "$bin" | grep -q 'vcs.modified=true'; then
	fail "the binary was built from a dirty work tree (is dist/ ignored?)"
fi

out=$(mktemp) err=$(mktemp)
trap 'rm -f "$out" "$err"' EXIT
set +e
(cd "$root/testdata/crosspkgflow" && "$bin" --format=json ./... >"$out" 2>"$err")
code=$?
set -e
if grep -q '"package_load_error"' "$err"; then
	head -5 "$err" >&2
	fail "package load errors (built with an older Go than the toolchain?)"
fi
[[ $code -eq 3 ]] || { tail -3 "$err" >&2; fail "exit $code on testdata/crosspkgflow, want 3"; }
n=$(go run "$root/scripts/countfindings" <"$out")
[[ $n -eq 7 ]] || fail "$n findings on testdata/crosspkgflow, want 7"
echo "release-smoke: ok ($n findings, exit $code)"
