FUZZTIME ?= 30s

.PHONY: build test test-linux vet-windows fuzz lint vuln check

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
FUZZ_TARGETS := bundle/DecodeFrame bundle/ParsePayload bundle/ParseShare shamir/Combine

fuzz: $(FUZZ_TARGETS:%=fuzz/%)

fuzz/%:
	go test -run '^$$' -fuzz '^Fuzz$(notdir $*)$$' -fuzztime $(FUZZTIME) -parallel 2 ./internal/$(patsubst %/,%,$(dir $*))

lint:
	GOBIN=$(CURDIR)/bin go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
	bin/golangci-lint run
	GOOS=windows bin/golangci-lint run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

# Use `make -j check` to run the checks in parallel.
check: test vet-windows lint vuln

# Render the README diagrams. Needs Google Chrome; set CHROME if it is elsewhere.
CHROME ?= /Applications/Google Chrome.app/Contents/MacOS/Google Chrome
.PHONY: diagram
diagram:
	for item in how-it-works.html:714 security.html:714 guide.html,files:370 guide.html,from-drives:315 guide.html,from-cards:427 guide.html,option-1:684 \
		guide.html,option-2:649 guide.html,maintain:478 guide.html,refresh:384; do \
	for theme in light dark; do \
		page=$${item%%:*}; file=$${page%%,*}; section=$${page#"$$file"}; section=$${section#,}; name=$${file%.html}; \
		"$(CHROME)" --headless=new --hide-scrollbars --force-device-scale-factor=2 --window-size=1200,$${item##*:} \
			--screenshot="$(CURDIR)/assets/$$name$${section:+-$$section}-$$theme.png" \
			"file://$(CURDIR)/assets/$$file#$${section:+$$section,}$$theme" || exit 1; \
	done; done
