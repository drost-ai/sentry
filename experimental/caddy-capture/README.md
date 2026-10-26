# EC-02 capture feasibility prototype (experimental)

Research code for E02 ticket EC-02. It is a **separate Go module**: the
shipped Sentry module does not import it, its dependencies are not in the
shipped `go.sum`, and nothing here is a supported capability.

- `probe/`: observation layer (pre-TLS and post-TLS connection wrappers, an
  HTTP handler probe) and the Caddy modules that host it
  (`caddy.listeners.sentry_raw_probe`, `caddy.listeners.sentry_plain_probe`,
  `http.handlers.sentry_semantic_probe`).
- `cmd/feasibility/`: starts Caddy v2.11.7 and two standard-library stacks
  on loopback in front of a harmless upstream and drives synthetic cases
  (valid and malformed HTTP/1.1 and HTTP/2, failed TLS, client
  certificates, half-close, slow headers, cancellation, HTTP/3
  advertisement, overhead).
- `results/summary.json`: sanitized summary of the last run;
  `linked-modules.txt` and `license-inventory.txt`: the prototype binary's
  module graph and a first-pass license classification.

Run (from this directory):

```sh
go run ./cmd/feasibility -out results/feasibility-run.json
```

Findings and the adapter decision: [docs/qualification/e02-capture-feasibility.md](../../docs/qualification/e02-capture-feasibility.md).
