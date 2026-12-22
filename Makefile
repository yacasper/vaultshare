FUZZTIME ?= 30s

.PHONY: build test test-linux vet-windows fuzz fuzz-frame fuzz-combine lint vuln check

build:
	CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/vaultshare

test:
	go test -race -shuffle=on ./...

# Run the tests on Linux in Docker. Named volumes keep the caches between runs.
test-linux:
	docker run --rm -v "$(CURDIR)":/src:ro -w /src \
		-v vaultshare-gomod:/go/pkg/mod -v vaultshare-gobuild:/root/.cache/go-build \
		-e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/src \
		golang:1.27.5 go test -race -shuffle=on ./...

# Windows tests run only in CI; this checks that code and tests compile there.
vet-windows:
	GOOS=windows go vet ./...

# Go runs one fuzz target per command. Use `make -j fuzz` to run them in parallel.
fuzz: fuzz-frame fuzz-combine

fuzz-frame:
	go test -run '^$$' -fuzz '^FuzzDecodeFrame$$' -fuzztime $(FUZZTIME) -parallel 4 ./internal/bundle

fuzz-combine:
	go test -run '^$$' -fuzz '^FuzzCombine$$' -fuzztime $(FUZZTIME) -parallel 4 ./internal/shamir

lint:
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

# Use `make -j check` to run the checks in parallel.
check: test vet-windows lint vuln
