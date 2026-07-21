#!/usr/bin/env bash
#
# Run the gcs test suite against multiple Go toolchains to catch breakage in the
# vendored coverage decode packages when Go bumps its internal cover format.
#
# For each version we set GOTOOLCHAIN=goX.Y.Z, which (Go 1.21+) auto-downloads
# the toolchain and re-execs it. That env also reaches the `go build -cover` the
# integration test shells out to, so each run exercises the full
# cover -> decode -> LCOV path under that exact toolchain.
#
# Usage:
#   scripts/test-go-versions.sh                 # default matrix + local toolchain
#   scripts/test-go-versions.sh 1.22.12 1.24.6  # explicit versions
#   GO_VERSIONS="1.23.12 1.25.1" scripts/test-go-versions.sh
#
# Exit status is non-zero if any version fails.

set -u

# Default matrix: latest patch of each supported minor. The floor must be >= the
# module's go directive (an older toolchain is refused by the go command).
DEFAULT_VERSIONS="1.21.13 1.22.12 1.23.12 1.24.6 1.25.1"

# Resolve the module directory (parent of this script's dir).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$(dirname "$SCRIPT_DIR")"

if [ "$#" -gt 0 ]; then
    VERSIONS="$*"
else
    VERSIONS="${GO_VERSIONS:-$DEFAULT_VERSIONS}"
fi

# Also test whatever toolchain is installed locally (labelled "local").
LOCAL_VER="$(go env GOVERSION 2>/dev/null || echo unknown)"

echo "Module:   $MODULE_DIR"
echo "Go floor: $(grep -E '^go ' "$MODULE_DIR/go.mod" | awk '{print $2}')"
echo "Matrix:   $VERSIONS (+ local $LOCAL_VER)"
echo

declare -a RESULTS
overall=0

run_one() {
    local label="$1" toolchain_env="$2"
    printf '=== %s ===\n' "$label"
    if ( cd "$MODULE_DIR" && env $toolchain_env go test ./... ); then
        RESULTS+=("PASS  $label")
    else
        RESULTS+=("FAIL  $label")
        overall=1
    fi
    echo
}

# Pinned toolchains.
for v in $VERSIONS; do
    run_one "go$v" "GOTOOLCHAIN=go$v"
done
# Local toolchain (whatever's on PATH), no override.
run_one "local ($LOCAL_VER)" "GOTOOLCHAIN=local"

echo "================ SUMMARY ================"
for r in "${RESULTS[@]}"; do echo "$r"; done
echo "========================================"
exit $overall
