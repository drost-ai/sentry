# Development image for the Linux Compose path. The build stage is pinned by
# digest and is not shipped; the runtime stage is `scratch` and contains only
# the three statically linked Sentry binaries (Go standard library + bbolt +
# x/sys, see docs/dependencies.md) — no OS packages.
FROM golang:1.27.4-bookworm@sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea AS build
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
