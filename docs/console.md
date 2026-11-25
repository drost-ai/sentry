# Operator console

`sentry-console` serves a read-only live view of one target in a browser:
requests as they arrive, a 60-second traffic chart, the rules that fired, the
current incident, the response timeline and the controls on the target with
their verification state.

It is a separate command that holds one reader principal's token and uses only
the public API ([api.md](api.md)). It changes nothing on the platform, and it
is not part of the `0.5.0` release artifacts: build it with
`go build ./cmd/sentry-console`.

## What it reads

| Data | Route | Notes |
| --- | --- | --- |
| Live stream | `GET /v1/events` | Starts at the journal head, long-polls, reconnects with backoff |
| Requests | `GET /v1/observations/{evidence_id}`, `POST /v1/observations/query` | Projection only: method, routes, status, source, disposition |
| Incidents | `GET /v1/incidents`, `GET /v1/incidents/{incident_id}` | Rules, counts and cited evidence |
| Actions | `GET /v1/actions`, `GET /v1/actions/{action_id}` | Request, authorization, applied and verified states |
| Assessments | `GET /v1/assessments/{assessment_id}` | Verdict and confidence |
| Request lines | `POST /v1/evidence/{evidence_id}/access` | Audited; see below |

The projection never contains a request path. The console shows route names
for ordinary traffic. For a request that an active incident cites it reads the
raw record through the audited route and shows the request line, when the
console's grant has `evidence.raw_read` and `-reveal-flagged` is on (the
default). Every such read appears in the platform's audit record under the
console's principal. An incident with no activity for 30 minutes is no longer
shown and its evidence is not read.

The console reads each finished request in detail up to `-read-budget` per
second (200 by default). Beyond that every request is still counted, but only
a sample is listed, and the page says so.

## Running it

Create a reader principal, grant it the target (add `evidence.raw_read` to
show request lines of flagged requests) and store its token in a file only its
owner can read ([identity-and-grants.md](identity-and-grants.md)). Then:

```sh
sentry-console serve -target demo-web -token-file /etc/drost-sentry/console.token
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-target` | required | Target to show |
| `-token-file` | one of the two | Owner-only file holding the reader's token |
| `-token-credential` | one of the two | Name of a systemd credential holding the token |
| `-api` | `http://127.0.0.1:18080` | Platform API base URL |
| `-listen` | `127.0.0.1:18090` | Address the console serves on |
| `-allowed-hosts` | none | Host names, besides loopback, the console answers to |
| `-allow-non-loopback` | off | Permit a `-listen` address that is not loopback |
| `-reveal-flagged` | on | Read request lines of flagged requests (audited) |
| `-read-budget` | 200 | Requests read in detail per second |

## Access

The console has no login. Anyone who can reach its address sees the target's
traffic, so it listens on loopback and is reached through a tunnel:

```sh
ssh -N -L 18090:127.0.0.1:18090 operator@sentry-host
```

Then open `http://localhost:18090/`. Serving it on another address needs
`-allow-non-loopback` and something in front that authenticates people.

The server answers only requests addressed to a loopback name or a name in
`-allowed-hosts`, which stops a page on another site from reading it through
a name that resolves to 127.0.0.1. It accepts `GET` and `HEAD` only, sends a
content policy that allows nothing but its own files, and never caches. The
page is three static files with no third-party code. Request lines are written
by attackers; the page places every value as text and never as markup.

## Running as a service

An example systemd unit. systemd reads the token file as root and hands the
service a private copy as a credential, so the console itself runs as an
unprivileged dynamic user that cannot read the file. `-token-credential`
names that copy; `-token-file` would refuse it, because systemd makes a
credential group-readable inside a directory only the service can open.

```ini
[Unit]
Description=Drost Sentry operator console (read-only, loopback)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/drost-sentry/bin/sentry-console serve -target demo-web -token-credential console.token
LoadCredential=console.token:/etc/drost-sentry/console.token
DynamicUser=yes
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_INET6
IPAddressDeny=any
IPAddressAllow=localhost
CapabilityBoundingSet=
MemoryMax=256M

[Install]
WantedBy=multi-user.target
```

## Limits

- The view is kept in memory. Totals count from when the console started, and
  a restart begins again from the last minute of traffic.
- "Contained" on the incident banner is the console's own label: an enforcing
  deny that cites the incident or covers its source has been applied. The
  platform has no such state.
- Only the live view exists. Incident, control and sensor pages, and any
  operator action, are not implemented.
- Sources are shown as the platform resolved them, in full.

## Trying it without an installation

`TestDemoStack` in `internal/console` serves the console on a platform,
gateway and sample upstream running inside the test process, with steady
traffic and a repeating probe and injection attempt:

```sh
SENTRY_CONSOLE_DEMO=127.0.0.1:18090 SENTRY_CONSOLE_DEMO_SECONDS=600 \
  go test -count=1 -timeout 0 -run TestDemoStack ./internal/console/
```
