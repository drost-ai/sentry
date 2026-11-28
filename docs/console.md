# Operator console

`sentry-console` serves a view of one target in a browser:

| Page | What it shows |
| --- | --- |
| Live | Requests as they arrive, a 60-second traffic chart, the rules that fired, the current incident, the response of the last hour and the controls in force |
| Incidents | Every incident of the target; one incident with its response stages, rules, cited requests, what the evidence cannot show, assessments and controls |
| Investigation | One agent's own record of its work on an incident, step by step: what it was asked, what it reasoned and ran, what came back and what it decided. Opened from the incident |
| Controls | Controls in force and the action history: who asked, under which grant, what the platform refused, the impact preview, the probe results and the ledger |
| Evidence | One request: its projection, its custody record and, on demand, its request line |
| Agents | The console's own principal, the agents that have acted and, with an administrator credential, every principal and grant |
| Sensors | Coverage per node and plane and the latest records, for targets with Kubernetes sensors |
| Health | Platform components, custody exceptions and the console's own state |

It is a separate command that uses only the public API ([api.md](api.md)).
It is not part of the `0.5.0` release artifacts: build it with
`go build ./cmd/sentry-console`.

## Credentials

The console holds up to three tokens. None of them reaches the browser.

| Credential | Principal | Used for | Needed |
| --- | --- | --- | --- |
| `-token-file` or `-token-credential` | A reader with a grant on the target | Everything the console reads | Always |
| `-admin-token-file` or `-admin-token-credential` | An administrator | Two reads only: the lists of principals and grants on the Agents page | Optional |
| `-operator-token-file` or `-operator-token-credential` | A defender whose grant has `action.release_others` | Releasing a control from the console | Optional |

Without the administrator credential the Agents page shows only what a reader
can see. Without the operator credential the console cannot change anything on
the platform. Both extra credentials are refused unless the console listens on
loopback, because it has no login. Grants are not changed from the console;
that stays with the API ([identity-and-grants.md](identity-and-grants.md)).

## Request lines

An ordinary read never contains a request path: the console shows route names.
A request line is read through the audited raw evidence route, which needs
`evidence.raw_read` in the reader's grant, and every such read appears in the
platform's audit record under the console's principal. `-reveal` chooses when:

| `-reveal` | Request lines read |
| --- | --- |
| `none` | Never |
| `flagged` | Requests an active incident cites |
| `incident` (default) | Every request of a source that has an active incident |
| `all` | Every request the console reads in detail |

A rule cites at most 32 requests, and a scan is far longer; `incident` shows
the rest of what that source sent. Opening an incident reads its cited
requests, and a request's page has a button that reads that one request. An
incident with no activity for 30 minutes counts as quiet: the live view no
longer shows it and its evidence is no longer read automatically.

An investigation's steps quote evidence, so the platform serves them only
through an audited read that needs `evidence.raw_read`. The console makes
that read each time an operator opens an investigation, and not on a timer.
With `-reveal none`, or without the capability, the page shows how the
investigation ended and no steps. A platform that keeps no investigation
records is never asked for them.

The console reads each finished request in detail up to `-read-budget` per
second (200 by default). Beyond that every request is still counted, but only
a sample is listed, and the page says so.

## Running it

```sh
sentry-console serve -target demo-web -token-file /etc/drost-sentry/console.token
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-target` | required | Target to show |
| `-token-file`, `-token-credential` | one is required | The reader's token: an owner-only file, or the name of a systemd credential |
| `-admin-token-file`, `-admin-token-credential` | none | Administrator token for the Agents page |
| `-operator-token-file`, `-operator-token-credential` | none | Token of the principal that releases controls |
| `-api` | `http://127.0.0.1:18080` | Platform API base URL |
| `-listen` | `127.0.0.1:18090` | Address the console serves on |
| `-allowed-hosts` | none | Host names, besides loopback, the console answers to |
| `-allow-non-loopback` | off | Permit a `-listen` address that is not loopback |
| `-reveal` | `incident` | Which request lines to read (see above) |
| `-read-budget` | 200 | Requests read in detail per second |

## Access

The console has no login. Anyone who can reach its address sees the target's
traffic and, if an operator credential is loaded, can release controls. It
therefore listens on loopback and is reached through a tunnel:

```sh
ssh -N -L 18090:127.0.0.1:18090 operator@sentry-host
```

Then open `http://localhost:18090/`. Serving it on another address needs
`-allow-non-loopback` and something in front that authenticates people.

What the server does to stay safe on a workstation's loopback:

- It answers only requests addressed to a loopback name or a name in
  `-allowed-hosts`, so a page on another site cannot read it through a name
  that resolves to 127.0.0.1.
- Data requests from a browser must come from the console's own page. Reading
  a request line and releasing a control are `POST` requests that also need a
  header only that page sends, so another site cannot make the operator's
  browser trigger them.
- It sends a content policy that allows nothing but its own files, and never
  caches. The page is a few static files with no third-party code.
- Request lines are written by attackers. The page places every value as text
  and never as markup.

## Running as a service

An example systemd unit. systemd reads the token files as root and hands the
service private copies as credentials, so the console itself runs as an
unprivileged dynamic user that cannot read the files. `-token-credential`
names such a copy; `-token-file` would refuse it, because systemd makes a
credential group-readable inside a directory only the service can open.

```ini
[Unit]
Description=Drost Sentry operator console (loopback)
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

- The view is kept in memory. Totals count from when the console started. On
  start it reloads the last minute of traffic, the current incidents and
  actions, and replays escalations, assessments and action transitions from
  the retained journal; on a very large journal that replay is partial.
- "Contained" on an incident is the console's own label: an enforcing deny
  that cites the incident or covers its source has been applied. The platform
  has no such state.
- "Requests blocked" on a control counts what this console saw since it
  started.
- The API cannot list assessments, so an assessment older than the retained
  journal is not shown.
- Sources are shown as the platform resolved them, in full.

## Trying it without an installation

`TestDemoStack` in `internal/console` serves the console on a platform,
gateway and sample upstream running inside the test process, with steady
traffic and a repeating probe and injection attempt:

```sh
SENTRY_CONSOLE_DEMO=127.0.0.1:18090 SENTRY_CONSOLE_DEMO_SECONDS=600 \
  go test -count=1 -timeout 0 -run TestDemoStack ./internal/console/
```

No agent runs in it. To let a real one join, set `SENTRY_CONSOLE_DEMO_AGENT`
to a directory: the stack grants its `defender` principal simulated blocks by
source and writes `platform-url` and `defender-token` there for the agent to
use.
