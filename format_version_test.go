package gcs

import (
	"strings"
	"testing"
	"time"

	"github.com/TNO-S3/WuppieFuzz-Golang/coverage"
)

// TestSupportedFormatVersions pins the coverage file-format versions the
// vendored decoder understands. Go's `-cover` instrumentation writes meta and
// counter files stamped with these versions; the decoder rejects anything
// newer (coverage/decodecounter/decodecounterfile.go). If a future Go release
// bumps a format version, refresh the vendored coverage/ packages from that
// Go's src/internal/coverage and update the values here and the supported-range
// note in README.md.
func TestSupportedFormatVersions(t *testing.T) {
	if coverage.MetaFileVersion != 1 {
		t.Errorf("MetaFileVersion = %d, want 1; vendored coverage/ packages changed — update docs/support matrix", coverage.MetaFileVersion)
	}
	if coverage.CounterFileVersion != 1 {
		t.Errorf("CounterFileVersion = %d, want 1; vendored coverage/ packages changed — update docs/support matrix", coverage.CounterFileVersion)
	}
}

// TestCurrentToolchainFormatDecodes builds a -cover binary with the active
// toolchain and confirms the vendored decoder turns its live counters into
// valid LCOV. Run under scripts/test-go-versions.sh, this is the load-bearing
// cross-version guard: a Go release that changes the cover format makes this
// fail here (rather than silently producing no coverage during fuzzing), with
// the decoder's "version data incompatibility" error pointing at the cause.
func TestCurrentToolchainFormatDecodes(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping process-based format check in -short mode")
	}

	gcsAddr, _ := startCoverTarget(t)
	conn := dialUntilReady(t, gcsAddr, 15*time.Second)
	defer conn.Close()

	lcov := dump(t, conn, false)
	if len(lcov) == 0 {
		t.Fatal("empty LCOV: the current Go toolchain's coverage format could not be decoded; " +
			"the vendored coverage/ packages likely need refreshing for this Go version")
	}
	if !strings.Contains(string(lcov), "SF:") || !strings.Contains(string(lcov), "DA:") {
		t.Fatalf("decoded output is not valid LCOV (format may have changed):\n%s", firstLines(lcov, 8))
	}
}
