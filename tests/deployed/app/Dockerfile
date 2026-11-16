# Test application for the deployed-topology runs (docs/deployed-recovery.md):
# the synthetic fixture (internal/fixture) as a customer's Compose
# application. POST /api/exchange answers with as many bytes as it
# received. Not part of any release. Build from the repository root:
#   docker build -f tests/deployed/app/Dockerfile -t drost-m4-app:COMMIT .
FROM golang:1.27.4-bookworm@sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea AS build
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOFLAGS=-trimpath
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN go build -ldflags '-s -w' -o /out/sentry-fixture ./cmd/sentry-fixture

FROM scratch
COPY --from=build /out/sentry-fixture /sentry-fixture
USER 65534:65534
LABEL ai.drost.sentry.test="deployed-topology upstream application; not a Sentry component"
ENTRYPOINT ["/sentry-fixture", "serve", "-listen", "0.0.0.0:8080", "-introspection-listen", "127.0.0.1:8081"]
