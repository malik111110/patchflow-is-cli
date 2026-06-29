.PHONY: build test vet fmt lint clean all release release-snapshot docker-build

VERSION ?= dev
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

BINARY  := patchflow-image-scanner
LDFLAGS = -s -w \
	-X github.com/patchflow/patchflow-is-cli/pkg/version.Version=$(VERSION) \
	-X github.com/patchflow/patchflow-is-cli/pkg/version.Commit=$(COMMIT) \
	-X github.com/patchflow/patchflow-is-cli/pkg/version.Date=$(DATE)

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BINARY) .

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

lint: vet
	@echo "lint: go vet OK (add golangci-lint to CI to extend)"

clean:
	rm -f $(BINARY) dist

all: fmt vet test build

# Release with goreleaser (requires goreleaser installed).
release:
	goreleaser release --clean

# Snapshot build for testing the release pipeline locally.
release-snapshot:
	goreleaser release --snapshot --clean

# Build container image locally with Podman (production uses goreleaser dockers).
docker-build:
	podman build \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg DATE=$(DATE) \
		-t patchflow/image-scanner:$(VERSION) \
		.
