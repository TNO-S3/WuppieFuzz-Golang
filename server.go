package gcs

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	cover "runtime/coverage"
	"time"
)

// WuppieFuzz LCOV coverage protocol.
//
// The fuzzer connects to us and, after every request it sends to the target,
// writes an 8-byte frame and reads back a block-framed response. See
// WuppieFuzz src/coverage_clients/lcov_client.rs for the reference client.
const (
	frameSize = 8

	// requestMagic is bytes [0:5] of every request frame. We reject frames
	// that don't start with it rather than blindly dumping counters.
	// requestFrame[5] is the command, [6] is always 1, [7] is the reset flag.
	cmdIndex   = 5
	resetIndex = 7

	blockCmdDump = 0x40 // request frame command: dump LCOV
)

var (
	requestMagic = []byte{0x01, 0xc0, 0xc0, 0x10, 0x07}

	blockCoverageInfo = []byte{0x11} // response block: coverage payload follows
	blockCmdOk        = []byte{0x20} // response block: end of transmission
)

// connDeadline bounds each request/response cycle so a fuzzer that dies
// mid-connection can't pin a goroutine forever.
const connDeadline = 30 * time.Second

// coverageEnabled reports whether the binary was built with `go build -cover`.
// WriteMeta returns an error ("no meta-data available") in an uninstrumented
// binary, which lets us make the blank import a no-op outside of fuzzing builds.
func coverageEnabled() bool {
	return cover.WriteMeta(io.Discard) == nil
}

// serve listens on addr and handles WuppieFuzz coverage connections until the
// process exits. A failure to bind is fatal: without the agent the fuzzer gets
// no coverage, so there is nothing useful to fall back to.
func serve(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("gcs: cannot listen on %s: %v", addr, err)
	}
	log.Printf("gcs: coverage agent listening on %s", addr)
	serveListener(ln)
}

// serveListener accepts and handles connections until ln is closed.
func serveListener(ln net.Listener) {
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleConnection(conn)
	}
}

// handleConnection drives the request loop for one fuzzer connection. WuppieFuzz
// keeps a single connection open for the whole run, but we also tolerate
// disconnect/reconnect: each connection just loops until it errors.
func handleConnection(conn net.Conn) {
	defer conn.Close()
	for {
		if err := handleRequest(conn); err != nil {
			if err != io.EOF {
				log.Printf("gcs: connection %s closed: %v", conn.RemoteAddr(), err)
			}
			return
		}
	}
}

// handleRequest reads and answers a single request frame. It returns an error
// only when the connection should be closed; a coverage-generation failure is
// reported to the fuzzer as an empty payload so one bad dump never kills the
// target process.
func handleRequest(conn net.Conn) error {
	conn.SetDeadline(time.Now().Add(connDeadline))

	var frame [frameSize]byte
	if _, err := io.ReadFull(conn, frame[:]); err != nil {
		return err
	}
	if !bytes.Equal(frame[:len(requestMagic)], requestMagic) {
		return fmt.Errorf("bad request magic %x", frame[:len(requestMagic)])
	}

	if frame[cmdIndex] == blockCmdDump {
		lcov, err := getLCOV()
		if err != nil {
			// Report the failure but keep the connection alive: send an
			// empty coverage block so the fuzzer's read succeeds.
			log.Printf("gcs: LCOV generation failed: %v", err)
			lcov = nil
		}
		if err := writeCoverageBlock(conn, lcov); err != nil {
			return err
		}
	}

	// The fuzzer asks us to reset counters after each request so that the
	// next dump reflects only the coverage of the next request. Reset happens
	// after the dump has been sent (WuppieFuzz semantics).
	if frame[resetIndex] != 0 {
		clearCounters()
	}

	_, err := conn.Write(blockCmdOk)
	return err
}

// writeCoverageBlock frames an LCOV payload as a CoverageInfo block:
// 0x11, little-endian uint32 length, then the raw LCOV bytes.
func writeCoverageBlock(w io.Writer, lcov []byte) error {
	var header [1 + 4]byte
	header[0] = blockCoverageInfo[0]
	binary.LittleEndian.PutUint32(header[1:], uint32(len(lcov)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	if len(lcov) > 0 {
		if _, err := w.Write(lcov); err != nil {
			return err
		}
	}
	return nil
}
