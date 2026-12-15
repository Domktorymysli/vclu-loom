.PHONY: gen data-model check fmt-check gen-check build vet test race test32 cross fuzz lint vulncheck contract contract-cert-selftest

GOLANGCI_LINT_VERSION ?= v2.16.0
FUZZTIME ?= 10s

# The data model XML is fetched from connectedhomeip and checked against the committed sha256 list,
# not vendored (its CSA notice forbids redistribution).
CHIP_COMMIT := 3e201930b3019c69194a6cc46f3505584dffdde0
DATA_MODEL_VERSION := 1.4.2
DATA_MODEL := out/chip-data-model/$(DATA_MODEL_VERSION)

data-model:
	cmd/loomgen/fetch-data-model.sh $(CHIP_COMMIT) third_party/connectedhomeip/data_model/$(DATA_MODEL_VERSION).sha256 $(DATA_MODEL)

# Regenerates clusters/ from the connectedhomeip data model XML; clusters/internal holds test-only clusters.
gen: data-model
	go run ./cmd/loomgen -spec $(DATA_MODEL) -out clusters
	go run ./cmd/loomgen -spec cmd/loomgen/testdata/unittesting -out clusters/internal
	go run ./cmd/loomgen -spec cmd/loomgen/testdata/pyobjects -out clusters/internal

# What CI runs on every push, minus lint and vulncheck.
check: fmt-check gen-check build vet race test32 cross

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "Run gofmt -w on:"; echo "$$out"; exit 1; fi
	@go mod tidy -diff

gen-check: gen
	@if [ -n "$$(git status --porcelain -- clusters)" ]; then git status --short -- clusters; echo "clusters/ is out of date: run make gen and commit"; exit 1; fi

build:
	go build ./...

vet:
	go vet ./...

test:
	go test ./... -timeout 5m

race:
	go test -race ./... -timeout 10m -coverprofile=coverage.out
	@go tool cover -func=coverage.out | tail -1

# 32-bit tests (Pi Zero has 32-bit userlands); runs where 386 runs natively, i.e. the linux/amd64 CI runner.
test32:
	@if [ "$$(go env GOHOSTOS)/$$(go env GOHOSTARCH)" = linux/amd64 ]; then echo "test32: GOARCH=386"; GOARCH=386 go test ./... -timeout 5m; else echo "test32: skipped on $$(go env GOHOSTOS)/$$(go env GOHOSTARCH)"; fi

# The library must build for every board vclu runs on.
cross:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=6 go build ./...
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build ./...
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./...
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...

# Runs every fuzz target for FUZZTIME.
fuzz:
	.github/fuzz.sh $(FUZZTIME)

lint:
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run

vulncheck:
	.github/govulncheck.sh

# Differential TLV check against the connectedhomeip python codec; needs python3.
contract:
	@command -v python3 >/dev/null || { echo "make contract needs python3"; exit 1; }
	LOOM_CONTRACT=1 go test -count=1 -v ./contract/...

# Certification test runner against the reference app in Docker (local, not in push CI).
contract-cert-selftest:
	contract/cert/selftest.sh
