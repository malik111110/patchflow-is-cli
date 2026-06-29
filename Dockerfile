# syntax=docker/dockerfile:1.7

# Build stage — Go toolchain matching the project (1.25.x).
FROM golang:1.25-alpine AS builder

WORKDIR /build

# Cache module downloads.
COPY go.mod go.sum ./
RUN go mod download

# Copy source.
COPY . .

# Build a static, CGo-free binary with version metadata baked in.
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
RUN CGO_ENABLED=0 go build -trimpath -ldflags \
    "-s -w \
    -X github.com/patchflow/patchflow-is-cli/pkg/version.Version=${VERSION} \
    -X github.com/patchflow/patchflow-is-cli/pkg/version.Commit=${COMMIT} \
    -X github.com/patchflow-is-cli/pkg/version.Date=${DATE}" \
    -o patchflow-image-scanner .

# Runtime stage — distroless, non-root, minimal attack surface.
# Includes CA certs so the resolver can reach HTTPS registries.
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /build/patchflow-image-scanner /usr/local/bin/patchflow-image-scanner

ENTRYPOINT ["/usr/local/bin/patchflow-image-scanner"]
CMD ["--help"]
