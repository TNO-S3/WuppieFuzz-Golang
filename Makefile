.PHONY: test test-short test-race test-matrix vet

# Standard test run under the local toolchain.
test:
	go test ./...

test-short:
	go test -short ./...

# Same as test, but with the race detector enabled. Catches data races in the
# concurrent paths (per-connection goroutines, counterMu-guarded counter
# read/reset) that a plain run can't.
test-race:
	go test -race ./...

vet:
	go vet ./...

# Run the suite against every Go version in the compatibility matrix. Downloads
# toolchains on demand (Go 1.21+). Override the set with:
#   make test-matrix VERSIONS="1.23.12 1.25.1"
test-matrix:
	GO_VERSIONS="$(VERSIONS)" ./scripts/test-go-versions.sh
