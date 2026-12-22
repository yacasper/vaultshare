.PHONY: build test lint vuln check

build:
	CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/vaultshare

test:
	go test -race -shuffle=on ./...

lint:
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

# Use `make -j check` to run the checks in parallel.
check: test lint vuln
