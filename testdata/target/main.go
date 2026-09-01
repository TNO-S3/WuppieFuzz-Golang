// Command target is a minimal HTTP server used by the gcs integration test. It
// exposes a /work endpoint whose branchy handler lights up coverage counters
// on demand, a /branch endpoint whose two arms (marked with gcs-test:
// comments) let tests assert that specific source lines are reported hit or
// not hit, and a /delayed endpoint that runs a marked line on a background
// goroutine gated by explicit test-controlled steps, for testing
// cross-goroutine coverage visibility. The coverage agent itself is wired in
// by gcsagent.go, gated behind the "gcsagent" build tag exactly as the
// README recommends for real targets, so a plain `go build .` here (no tag)
// omits it entirely.
//
// The agent's TCP address comes from GCS_ADDR; the HTTP address from HTTP_ADDR.
// Build it with `go build -tags gcsagent -cover -covermode=atomic` and run
// with GOCOVERDIR set so runtime/coverage counters are live.
package main

import (
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
)

func work(n int) int {
	total := 0
	for i := 0; i < n; i++ {
		switch {
		case i%15 == 0:
			total += 15
		case i%3 == 0:
			total += 3
		case i%5 == 0:
			total += 5
		default:
			total += i
		}
	}
	return total
}

// branch executes exactly one of two arms depending on takeThen. Each arm's
// return statement is marked with a unique gcs-test: comment so the
// integration test can look up its exact source line number.
func branch(takeThen bool) string {
	if takeThen {
		return "then" // gcs-test:branch-then
	}
	return "else" // gcs-test:branch-else
}

// delayedPhase tracks a /delayed goroutine's progress. The transition to
// "executed" is gated by an explicit release from the test (see
// /delayed/proceed), and the goroutine blocks forever after that, so once
// "executed" is observed it's guaranteed to still be running - polling this
// endpoint is a synchronization signal, not a race against wall-clock timing.
type delayedPhase int32

const (
	phaseIdle delayedPhase = iota
	phaseWaiting
	phaseExecuted
)

func (p delayedPhase) String() string {
	switch p {
	case phaseWaiting:
		return "waiting"
	case phaseExecuted:
		return "executed"
	default:
		return "idle"
	}
}

var currentPhase atomic.Int32

// delayedLine is executed by the /delayed goroutine once released from the
// proceed gate, giving the integration test one specific line to check
// coverage for.
func delayedLine() {
	_ = 1 // gcs-test:delayed-line
}

// delayedProceed gates the /delayed goroutine: it blocks until the test
// explicitly releases it via /delayed/proceed.
var (
	delayedMu      sync.Mutex
	delayedProceed chan struct{}
)

func main() {
	http.HandleFunc("/work", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, work(1000))
	})
	http.HandleFunc("/branch", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, branch(r.URL.Query().Get("take") == "then"))
	})
	http.HandleFunc("/delayed/start", func(w http.ResponseWriter, r *http.Request) {
		delayedMu.Lock()
		proceed := make(chan struct{})
		delayedProceed = proceed
		delayedMu.Unlock()

		currentPhase.Store(int32(phaseWaiting))
		go func() {
			<-proceed
			delayedLine()
			currentPhase.Store(int32(phaseExecuted))
			select {} // block forever: guarantees this goroutine is still running whenever "executed" is observed
		}()
		w.WriteHeader(http.StatusAccepted)
	})
	http.HandleFunc("/delayed/proceed", func(w http.ResponseWriter, r *http.Request) {
		delayedMu.Lock()
		ch := delayedProceed
		delayedMu.Unlock()
		close(ch)
	})
	http.HandleFunc("/delayed/status", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, delayedPhase(currentPhase.Load()).String())
	})
	addr := os.Getenv("HTTP_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8099"
	}
	if err := http.ListenAndServe(addr, nil); err != nil {
		fmt.Fprintln(os.Stderr, "target:", err)
		os.Exit(1)
	}
}
