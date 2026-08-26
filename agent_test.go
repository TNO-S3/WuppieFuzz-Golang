package gcs

import (
	"bytes"
	"encoding/binary"
	"io"
	"log"
	"net"
	"os"
	"testing"
	"time"
)

// TestMain buffers gcs's own log output for the whole run instead of letting
// it print directly. Some of it is expected noise, not failure: unit tests
// below deliberately dump without -cover and send malformed frames to
// exercise error paths, and this package's init() logs when it finds no
// coverage build - which is true of this very test binary, since `go test`
// doesn't pass -cover. Buffering keeps a passing run's output clean; a
// failing run (or -v) still gets to see everything.
func TestMain(m *testing.M) {
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)

	code := m.Run()

	if code != 0 || testing.Verbose() {
		os.Stderr.Write(logBuf.Bytes())
	}
	os.Exit(code)
}

// buildDumpFrame constructs the 8-byte request frame WuppieFuzz sends.
func buildDumpFrame(reset bool) []byte {
	frame := make([]byte, frameSize)
	copy(frame, requestMagic)
	frame[cmdIndex] = blockCmdDump
	frame[6] = 1
	if reset {
		frame[resetIndex] = 1
	}
	return frame
}

func TestWriteCoverageBlockFraming(t *testing.T) {
	lcov := []byte("TN:\nSF:foo.go\nDA:1,1\nend_of_record\n")
	var buf bytes.Buffer
	if err := writeCoverageBlock(&buf, lcov); err != nil {
		t.Fatalf("writeCoverageBlock: %v", err)
	}
	got := buf.Bytes()
	if got[0] != blockCoverageInfo[0] {
		t.Fatalf("block type = %#x, want %#x", got[0], blockCoverageInfo[0])
	}
	size := binary.LittleEndian.Uint32(got[1:5])
	if int(size) != len(lcov) {
		t.Fatalf("framed length = %d, want %d", size, len(lcov))
	}
	if !bytes.Equal(got[5:], lcov) {
		t.Fatalf("payload mismatch: %q", got[5:])
	}
}

func TestWriteCoverageBlockEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := writeCoverageBlock(&buf, nil); err != nil {
		t.Fatalf("writeCoverageBlock: %v", err)
	}
	got := buf.Bytes()
	if len(got) != 5 {
		t.Fatalf("empty block should be 5 bytes, got %d", len(got))
	}
	if binary.LittleEndian.Uint32(got[1:5]) != 0 {
		t.Fatalf("empty block length field should be 0")
	}
}

// serveOneConn wires handleConnection to one side of an in-memory pipe and
// returns the other side for the test to drive.
func serveOneConn(t *testing.T) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	go handleConnection(server)
	t.Cleanup(func() { client.Close() })
	return client
}

// readResponse consumes response blocks until CmdOk, returning the
// concatenated LCOV payload from any CoverageInfo blocks.
func readResponse(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var lcov []byte
	for {
		var typ [1]byte
		if _, err := io.ReadFull(conn, typ[:]); err != nil {
			t.Fatalf("reading block type: %v", err)
		}
		switch typ[0] {
		case blockCoverageInfo[0]:
			var sz [4]byte
			if _, err := io.ReadFull(conn, sz[:]); err != nil {
				t.Fatalf("reading block size: %v", err)
			}
			payload := make([]byte, binary.LittleEndian.Uint32(sz[:]))
			if _, err := io.ReadFull(conn, payload); err != nil {
				t.Fatalf("reading payload: %v", err)
			}
			lcov = append(lcov, payload...)
		case blockCmdOk[0]:
			return lcov
		default:
			t.Fatalf("unexpected block type %#x", typ[0])
		}
	}
}

func TestHandleRequestDumpFraming(t *testing.T) {
	conn := serveOneConn(t)
	if _, err := conn.Write(buildDumpFrame(false)); err != nil {
		t.Fatalf("writing frame: %v", err)
	}
	// Without -cover this yields an empty payload, but the framing (CoverageInfo
	// then CmdOk) must still be well formed.
	readResponse(t, conn)
}

func TestHandleRequestBadMagicClosesConn(t *testing.T) {
	conn := serveOneConn(t)
	bad := make([]byte, frameSize)
	bad[0] = 0xFF
	if _, err := conn.Write(bad); err != nil {
		t.Fatalf("writing frame: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	// The server should reject the frame and close without any response bytes.
	var b [1]byte
	if _, err := conn.Read(b[:]); err == nil {
		t.Fatalf("expected connection close on bad magic, read %#x", b[0])
	}
}

func TestHandleRequestNonDumpJustAcks(t *testing.T) {
	conn := serveOneConn(t)
	frame := make([]byte, frameSize)
	copy(frame, requestMagic) // valid magic, cmd byte 0 (not a dump)
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("writing frame: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		t.Fatalf("reading ack: %v", err)
	}
	if b[0] != blockCmdOk[0] {
		t.Fatalf("non-dump response = %#x, want CmdOk %#x", b[0], blockCmdOk[0])
	}
}
