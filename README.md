# WuppieFuzz

TNO developed WuppieFuzz, a coverage-guided REST API fuzzer developed on top of
LibAFL, targeting a wide audience of end-users, with a strong focus on
ease-of-use, explainability of the discovered flaws and modularity. WuppieFuzz
supports all three settings of testing (black box, grey box and white box).

## WuppieFuzz-Golang

This package hooks into Go's standard [coverage profiling](https://go.dev/doc/build-cover)
support. Blank-importing it into a program built with `go build -cover` starts
an in-process TCP server that speaks WuppieFuzz's LCOV coverage protocol,
serving live line-coverage counters read directly from the running process.

Because coverage counters only exist inside the running process, the agent has
to be compiled into your target — there's no out-of-process way to read them.

### Usage

#### Setup

Install the package:

```console
$ go get github.com/TNO-S3/WuppieFuzz-Golang
```

Add a build-tagged file to your `main` package so the agent is only linked into
fuzz builds:

```go
//go:build gcsagent

package main

import _ "github.com/TNO-S3/WuppieFuzz-Golang"
```

Build with the tag and coverage instrumentation, then run:

```console
$ go build -tags gcsagent -cover -covermode=atomic -o app_fuzz .
$ GCS_ADDR=127.0.0.1:3001 GOCOVERDIR=$(mktemp -d) ./app_fuzz
```

A normal `go build .` (without `-tags gcsagent`) omits the agent entirely, so
production builds are unaffected. `GOCOVERDIR` only needs to point at a writable
directory; the agent reads counters from memory and never depends on files being
flushed there. See [`testdata/target`](./testdata/target) for a minimal example
target.

Point WuppieFuzz at the agent:

```yaml
coverage_format: lcov
coverage_host: 127.0.0.1:3001
```

#### Starting the target

You can run the program as usual, without any additional steps. The agent
launches its own goroutine at startup to handle the WuppieFuzz connection.

### Configuration

| Env var           | Default            | Purpose                                                             |
|-------------------|--------------------|-----------------------------------------------------------------------|
| `GCS_ADDR`        | `127.0.0.1:3001`   | TCP address the agent listens on.                                   |
| `GCS_TRIM_PREFIX` | main module path   | Import-path prefix stripped from LCOV `SF:` records (see below).    |

`-covermode=atomic` is recommended for concurrent servers so counter updates are
race-free.

### Source paths in the report

Go's coverage meta-data names each file by its import path plus base name
(`github.com/you/svc/ctrl/a.go`), not a filesystem path. WuppieFuzz generates its
HTML report by running `genhtml` with its working directory set to `source_dir`,
resolving each `SF:` record as `source_dir/<SF>`. So the agent strips the main
module's path, emitting module-relative records (`ctrl/a.go`) that resolve when
**`source_dir` is set to the module root**:

```yaml
coverage_format: lcov
source_dir: /abs/path/to/your/module   # the dir containing go.mod
```

The prefix is taken from the binary's build info automatically. Override it with
`GCS_TRIM_PREFIX` (e.g. if you build from a subdirectory), or set it empty to
keep full import paths. Dependency files (outside the main module) keep their
import-path form since they don't live under `source_dir`.

### Go version support

Supported: the Go versions listed in the compatibility matrix (currently
1.21 – 1.25; the go.mod floor is 1.21) via a suite that runs the full
cover → decode → LCOV path under each supported toolchain
(`make test-matrix`, `.github/workflows/compat.yml`). When a new Go release
ships, both of those need bumping to extend support to it.

## Credits

PT Labs, Ivan Kapranov.
