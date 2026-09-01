// Package gcs is an in-process coverage agent for Go programs fuzzed with
// WuppieFuzz. Blank-importing it into a program built with `go build -cover`
// starts a TCP server that speaks WuppieFuzz's LCOV coverage protocol, serving
// live line-coverage counters read straight from the running process.
//
// The agent must run inside the target process: runtime/coverage.WriteCounters
// and ClearCounters only operate on the in-memory counters of the current
// binary, so there is no out-of-process way to collect them. Importing the
// package is harmless in non-coverage builds — Start detects the absence of
// coverage instrumentation and does nothing.
package gcs

import (
	"log"
	"os"
	"sync"
	"time"
)

// defaultAddr is the listen address used when GCS_ADDR is unset. It matches
// WuppieFuzz's default coverage_host (localhost:3001) and binds to loopback
// only, since the fuzzer always runs on the same host as its target.
const defaultAddr = "127.0.0.1:3001"

// startOnce ensures the server is launched at most once, whether triggered by
// init or by a direct Start call.
var startOnce sync.Once

// Addr returns the address the agent listens on: $GCS_ADDR if set, else the
// default. Exposing it as a function keeps the env lookup in one place.
func Addr() string {
	if a := os.Getenv("GCS_ADDR"); a != "" {
		return a
	}
	return defaultAddr
}

// coverageReadyTimeout bounds how long Start waits for the coverage runtime to
// register its meta-data. In a -cover build the meta-data becomes available as
// soon as package initialisation finishes; in a normal build it never does, so
// this doubles as the "is this a coverage build?" check.
const coverageReadyTimeout = 2 * time.Second

// Start launches the coverage server in a background goroutine. It is safe to
// call multiple times; only the first call has any effect.
//
// The server is bound only once the runtime reports coverage meta-data. This
// matters for two reasons: coverage meta-data is not yet registered while
// package init functions run (this package's init runs before the main
// package's coverage setup), and in a binary built without -cover it never
// appears — so a stray import never opens a port or changes the behaviour of a
// production build.
func Start() {
	startOnce.Do(func() {
		go startWhenReady(Addr())
	})
}

func startWhenReady(addr string) {
	deadline := time.Now().Add(coverageReadyTimeout)
	for {
		if coverageEnabled() {
			serve(addr)
			return
		}
		if time.Now().After(deadline) {
			log.Print("gcs: no coverage meta-data (binary not built with -cover?); coverage agent disabled")
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func init() {
	Start()
}
