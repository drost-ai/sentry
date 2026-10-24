# Development image for the Linux Compose path. The build stage is pinned by
# digest and is not shipped; the runtime stage is `scratch` and contains only
# the three statically linked Sentry binaries (Go standard library + bbolt +
# x/sys, see docs/dependencies.md) — no OS packages.
FROM golang:1.27.3-bookworm@sha256:972b4110ba0f47539a975c31e52c64765e1ff19f2d74469ae4a595c6676e80a5 AS build
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOFLAGS=-trimpath
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN for b in sentry-platform sentry-gateway sentry-fixture; do \
      go build -ldflags '-s -w' -o /out/$b ./cmd/$b || exit 1; \
    done

FROM scratch
COPY --from=build /out/ /sentry/
