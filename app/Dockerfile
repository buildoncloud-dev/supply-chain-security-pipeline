# syntax=docker/dockerfile:1.7
#
# Two stages, no shell in the runtime image, fixed nonroot UID.
# The build stage is intentionally separate so the shipped image contains
# nothing but the static binary and its CA bundle.

FROM golang:1.24-alpine AS build

WORKDIR /src

# Dependencies first: go.mod is stable, so this layer caches across code edits.
COPY go.mod ./
RUN go mod download

COPY *.go ./

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

# -trimpath removes absolute build paths; -s -w strips debug info. Together they
# make the binary reproducible for a given toolchain and source tree.
RUN CGO_ENABLED=0 GOOS=linux go build \
        -trimpath \
        -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
        -o /out/payments-api . \
    && go test ./...

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="payments-api" \
      org.opencontainers.image.description="Demo service for the signed-and-attested supply chain" \
      org.opencontainers.image.source="https://github.com/example/supply-chain-security-pipeline" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /out/payments-api /usr/local/bin/payments-api

# 65532 is the distroless nonroot UID. Stating it explicitly (rather than
# inheriting it from the base tag) is what the admission policy checks.
USER 65532:65532

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/payments-api"]
