// Command target is a minimal HTTP server used by the gcs integration test. It
// exposes a /work endpoint whose branchy handler lights up coverage counters
// on demand, and a /branch endpoint whose two arms (marked with gcs-test:
// comments) let tests assert that specific source lines are reported hit or
// not hit. The coverage agent itself is wired in by gcsagent.go, gated
// behind the "gcsagent" build tag exactly as the README recommends for real
// targets, so a plain `go build .` here (no tag) omits it entirely.
//
// The agent's TCP address comes from GCS_ADDR; the HTTP address from HTTP_ADDR.
// Build it with `go build -tags gcsagent -cover -covermode=atomic` and run
// with GOCOVERDIR set so runtime/coverage counters are live.
package main

import (
	"fmt"
	"net/http"
	"os"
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

func main() {
	http.HandleFunc("/work", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, work(1000))
	})
	http.HandleFunc("/branch", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, branch(r.URL.Query().Get("take") == "then"))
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
