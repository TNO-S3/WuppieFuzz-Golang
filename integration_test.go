package gcs

import (
	"bufio"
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

func firstLines(b []byte, n int) string {
	lines := strings.SplitN(string(b), "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}
