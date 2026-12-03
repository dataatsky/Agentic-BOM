# syntax=docker/dockerfile:1.7
# Multi-stage, zero-dependency, non-root container image for agbom-gate.
#
# Build from the repository root:
#   docker build -f examples/Dockerfile -t agbom-gate:latest .
#
# Run as a multi-server Streamable HTTP MCP Gateway:
#   docker run --rm -p 8080:8080 \
#     -v "$(pwd)/agbom.json:/etc/agbom/agbom.json:ro" \
#     -v "$(pwd)/agbom.dsse.sig:/etc/agbom/agbom.dsse.sig:ro" \
#     -v "$(pwd)/agbom.pub:/etc/agbom/agbom.pub:ro" \
#     -v "$(pwd)/examples/routes.json:/etc/agbom/routes.json:ro" \
#     agbom-gate:latest proxy \
#       --agbom /etc/agbom/agbom.json \
#       --sig /etc/agbom/agbom.dsse.sig \
#       --pub-key /etc/agbom/agbom.pub \
#       --listen :8080 \
#       --routes-file /etc/agbom/routes.json

FROM golang:1.27-alpine AS builder

WORKDIR /src

# Copy module manifest and source (zero external Go dependencies).
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

# Build a statically linked, stripped Linux binary with embedded version metadata.
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=0.3.0
ARG COMMIT=none
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -buildvcs=false -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o /out/agbom-gate ./cmd/agbom-gate

# Minimal distroless runtime image (non-root UID 65532, includes CA roots).
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/agbom-gate /agbom-gate

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/agbom-gate"]
CMD ["--help"]
