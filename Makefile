.PHONY: test test-short test-matrix vet

# Standard test run under the local toolchain.
test:
	go test ./...

test-short:
	go test -short ./...

vet:
	go vet ./...

# Run the suite against every Go version in the compatibility matrix. Downloads
# toolchains on demand (Go 1.21+). Override the set with:
#   make test-matrix VERSIONS="1.23.12 1.25.1"
test-matrix:
	GO_VERSIONS="$(VERSIONS)" ./scripts/test-go-versions.sh
