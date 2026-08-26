package gcs

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// countCoveredLines returns how many DA: records in an LCOV blob have a
// non-zero hit count.
func countCoveredLines(lcov []byte) int {
	covered := 0
	sc := bufio.NewScanner(strings.NewReader(string(lcov)))
	for sc.Scan() {
		rest, ok := strings.CutPrefix(sc.Text(), "DA:")
		if !ok {
			continue
		}
		_, countStr, ok := strings.Cut(rest, ",")
		if !ok {
			continue
		}
		if c, err := strconv.Atoi(countStr); err == nil && c > 0 {
			covered++
		}
	}
	return covered
}

// getFreeAddr asks the OS for an unused loopback TCP port and returns "127.0.0.1:PORT".
// This is only done as a probe to check which address is free; the port is closed
// before returning, so the caller must bind it immediately after.
// If the test fails with EADDRINUSE, it's because another process
// bound the port in the TOCTOU window - an acceptable risk.
func getFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func dialUntilReady(t *testing.T, addr string, timeout time.Duration) net.Conn {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if conn, err := net.Dial("tcp", addr); err == nil {
			return conn
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", addr)
	return nil
}

func dump(t *testing.T, conn net.Conn, reset bool) []byte {
	t.Helper()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(buildDumpFrame(reset)); err != nil {
		t.Fatalf("write dump frame: %v", err)
	}
	return readResponse(t, conn)
}

// startCoverTarget builds testdata/target with `go build -cover` using the
// current toolchain, starts it, and returns its coverage-agent and HTTP
// addresses. It registers cleanup to kill the process. The whole flow runs
// under whatever toolchain GOTOOLCHAIN selects, so it doubles as the
// cross-Go-version format check when driven by scripts/test-go-versions.sh.
func startCoverTarget(t *testing.T) (gcsAddr, httpAddr string) {
	t.Helper()
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "target")
	build := exec.Command("go", "build", "-tags", "gcsagent", "-cover", "-covermode=atomic", "-o", bin, "./testdata/target")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building cover target: %v\n%s", err, out)
	}

	gcsAddr = getFreeAddr(t)
	httpAddr = getFreeAddr(t)
	covdir := filepath.Join(tmp, "covdata")
	if err := os.Mkdir(covdir, 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"GCS_ADDR="+gcsAddr,
		"HTTP_ADDR="+httpAddr,
		"GOCOVERDIR="+covdir,
	)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting target: %v", err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	return gcsAddr, httpAddr
}

// TestProtocolAgainstCoverBuild builds the testdata target with `go build -cover`,
// runs it, and drives the full WuppieFuzz coverage protocol against its live
// runtime/coverage counters. This is the real end-to-end check: it exercises the
// same code path a fuzzed binary uses, which `go test -cover` cannot (that path
// uses legacy instrumentation, leaving runtime/coverage meta-data empty).
func TestProtocolAgainstCoverBuild(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping process-based integration test in -short mode")
	}

	gcsAddr, httpAddr := startCoverTarget(t)

	conn := dialUntilReady(t, gcsAddr, 15*time.Second)
	defer conn.Close()

	base := dump(t, conn, false)
	if !strings.Contains(string(base), "SF:") || !strings.Contains(string(base), "DA:") {
		t.Fatalf("baseline dump is not valid LCOV:\n%s", firstLines(base, 8))
	}
	// SF: paths must be module-relative (trimmed of the module prefix) so
	// genhtml/lcov resolve them against source_dir. The testdata target shares
	// this module, so its main file should appear as testdata/target/main.go,
	// never github.com/TNO-S3/WuppieFuzz-Golang/testdata/target/main.go.
	if !strings.Contains(string(base), "SF:testdata/target/main.go") {
		t.Errorf("baseline LCOV missing module-relative target source file:\n%s", firstLines(base, 8))
	}
	if strings.Contains(string(base), "SF:github.com/TNO-S3/WuppieFuzz-Golang/testdata/") {
		t.Errorf("SF paths were not trimmed to module-relative:\n%s", firstLines(base, 8))
	}

	// Hit the branchy handler, then confirm a cumulative (no-reset) dump grew.
	hitEndpoint(t, httpAddr)
	after := dump(t, conn, false)
	if countCoveredLines(after) <= countCoveredLines(base) {
		t.Fatalf("coverage did not grow after request: base=%d after=%d",
			countCoveredLines(base), countCoveredLines(after))
	}

	// A reset dump returns current coverage then clears counters; the next dump
	// must show fewer covered lines.
	dump(t, conn, true)
	afterReset := dump(t, conn, false)
	if countCoveredLines(afterReset) >= countCoveredLines(after) {
		t.Fatalf("reset did not reduce coverage: after=%d afterReset=%d",
			countCoveredLines(after), countCoveredLines(afterReset))
	}

	// Reconnect (a fuzzer may drop and re-open the connection mid-run).
	conn.Close()
	conn2 := dialUntilReady(t, gcsAddr, 5*time.Second)
	defer conn2.Close()
	if !strings.Contains(string(dump(t, conn2, false)), "SF:") {
		t.Fatalf("reconnected dump is not valid LCOV")
	}
}

func hitEndpoint(t *testing.T, httpAddr string) {
	t.Helper()
	resp, err := http.Get("http://" + httpAddr + "/work")
	if err != nil {
		t.Fatalf("GET /work: %v", err)
	}
	resp.Body.Close()
}

func hitBranch(t *testing.T, httpAddr, take string) {
	t.Helper()
	resp, err := http.Get("http://" + httpAddr + "/branch?take=" + take)
	if err != nil {
		t.Fatalf("GET /branch?take=%s: %v", take, err)
	}
	resp.Body.Close()
}

// parseLCOVHits maps "file -> line -> hit count" from an LCOV blob, so tests
// can assert that specific lines - not just aggregate totals - were hit.
func parseLCOVHits(t *testing.T, lcov []byte) map[string]map[int]int {
	t.Helper()
	hits := make(map[string]map[int]int)
	var file string
	sc := bufio.NewScanner(strings.NewReader(string(lcov)))
	for sc.Scan() {
		line := sc.Text()
		if sf, ok := strings.CutPrefix(line, "SF:"); ok {
			file = sf
			if hits[file] == nil {
				hits[file] = make(map[int]int)
			}
			continue
		}
		rest, ok := strings.CutPrefix(line, "DA:")
		if !ok {
			continue
		}
		lnStr, countStr, ok := strings.Cut(rest, ",")
		if !ok {
			continue
		}
		ln, err1 := strconv.Atoi(lnStr)
		count, err2 := strconv.Atoi(countStr)
		if err1 == nil && err2 == nil && file != "" {
			hits[file][ln] = count
		}
	}
	return hits
}

// markerLine returns the 1-based line number of the line in path containing
// marker, failing the test if it's missing or not unique. This lets tests
// pin an assertion to a specific source line without hard-coding line numbers
// that would silently drift out of sync as the target file is edited.
func markerLine(t *testing.T, path, marker string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	found := -1
	for i, l := range strings.Split(string(data), "\n") {
		if strings.Contains(l, marker) {
			if found != -1 {
				t.Fatalf("marker %q appears more than once in %s", marker, path)
			}
			found = i + 1
		}
	}
	if found == -1 {
		t.Fatalf("marker %q not found in %s", marker, path)
	}
	return found
}

// TestLCOVLineAccuracy verifies that DA: hit-counts reflect exactly which
// source lines executed, rather than just "some" coverage growing: it takes
// one arm of the target's /branch handler and checks that only that arm's
// line is reported hit, then flips to the other arm and checks the opposite.
func TestLCOVLineAccuracy(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping process-based integration test in -short mode")
	}

	gcsAddr, httpAddr := startCoverTarget(t)
	conn := dialUntilReady(t, gcsAddr, 15*time.Second)
	defer conn.Close()

	const targetFile = "testdata/target/main.go"
	thenLine := markerLine(t, targetFile, "gcs-test:branch-then")
	elseLine := markerLine(t, targetFile, "gcs-test:branch-else")

	dump(t, conn, true) // zero counters before the first assertion

	hitBranch(t, httpAddr, "then")
	afterThen := parseLCOVHits(t, dump(t, conn, false))
	if afterThen[targetFile][thenLine] == 0 {
		t.Errorf("then-branch line %d not marked hit: %v", thenLine, afterThen[targetFile])
	}
	if afterThen[targetFile][elseLine] != 0 {
		t.Errorf("else-branch line %d marked hit but was not executed: %v", elseLine, afterThen[targetFile])
	}

	dump(t, conn, true) // reset before taking the opposite branch
	hitBranch(t, httpAddr, "else")
	afterElse := parseLCOVHits(t, dump(t, conn, false))
	if afterElse[targetFile][elseLine] == 0 {
		t.Errorf("else-branch line %d not marked hit: %v", elseLine, afterElse[targetFile])
	}
	if afterElse[targetFile][thenLine] != 0 {
		t.Errorf("then-branch line %d marked hit but was not executed: %v", thenLine, afterElse[targetFile])
	}
}

func firstLines(b []byte, n int) string {
	lines := strings.SplitN(string(b), "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

// startDelayed tells the target to start a goroutine that blocks until
// releaseDelayed(t, httpAddr) is called, then executes delayedLine and
// blocks forever.
func startDelayed(t *testing.T, httpAddr string) {
	t.Helper()
	resp, err := http.Get("http://" + httpAddr + "/delayed/start")
	if err != nil {
		t.Fatalf("GET /delayed/start: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("GET /delayed/start: status %s", resp.Status)
	}
}

// releaseDelayed unblocks the goroutine started by startDelayed.
func releaseDelayed(t *testing.T, httpAddr string) {
	t.Helper()
	resp, err := http.Get("http://" + httpAddr + "/delayed/proceed")
	if err != nil {
		t.Fatalf("GET /delayed/proceed: %v", err)
	}
	resp.Body.Close()
}

func fetchPhase(t *testing.T, httpAddr string) string {
	t.Helper()
	resp, err := http.Get("http://" + httpAddr + "/delayed/status")
	if err != nil {
		t.Fatalf("GET /delayed/status: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading /delayed/status body: %v", err)
	}
	return strings.TrimSpace(string(body))
}

// waitForPhase polls /delayed/status until it reports phase. Since each
// phase transition in the target is gated behind an explicit release from
// the test (not a sleep), this is purely a "has the update propagated yet"
// check - the ordering itself is guaranteed by the gates, not by timing.
func waitForPhase(t *testing.T, httpAddr, phase string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := fetchPhase(t, httpAddr); got == phase {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for phase %q (last was %q)", phase, fetchPhase(t, httpAddr))
}

// TestCoverageVisibleAcrossGoroutines verifies that a line executed by a
// goroutine in the target process is picked up by a coverage dump made from
// outside that goroutine while it's still running, not just after it exits.
// The target's /delayed goroutine blocks on a "proceed" gate before running
// delayedLine, then blocks forever afterward, so the two dumps below land at
// deterministically known points with no reliance on wall-clock timing: one
// while the line is provably not yet executed, one while it's provably
// executed and the goroutine is provably still alive. A third check after
// the goroutine exits would be redundant: coverage counters are a single
// global array, not per-goroutine state reconciled at exit, so there's no
// mechanism by which exiting could un-hit a line already observed as hit.
func TestCoverageVisibleAcrossGoroutines(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping process-based integration test in -short mode")
	}

	gcsAddr, httpAddr := startCoverTarget(t)
	conn := dialUntilReady(t, gcsAddr, 15*time.Second)
	defer conn.Close()

	const targetFile = "testdata/target/main.go"
	line := markerLine(t, targetFile, "gcs-test:delayed-line")

	dump(t, conn, true) // zero counters before starting the goroutine
	startDelayed(t, httpAddr)

	// Before: the goroutine is blocked on the proceed gate and cannot have
	// run delayedLine yet.
	before := parseLCOVHits(t, dump(t, conn, false))
	if before[targetFile][line] != 0 {
		t.Fatalf("line %d already hit before the goroutine executed it: %v", line, before[targetFile])
	}

	releaseDelayed(t, httpAddr)
	waitForPhase(t, httpAddr, "executed")

	// During: the line has executed and the goroutine blocks forever
	// afterward, so it's guaranteed to still be running at this point.
	during := parseLCOVHits(t, dump(t, conn, false))
	if during[targetFile][line] == 0 {
		t.Fatalf("line %d not hit while the goroutine was still running: %v", line, during[targetFile])
	}
}
