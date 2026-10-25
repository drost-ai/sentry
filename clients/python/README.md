# Sentry contract client (Python, standard library only)

`sentry_contract_client` is an independent, deterministic client for the
Sentry v1 HTTP API. It is test and conformance infrastructure, not an AI
agent: it contains no model, provider, prompt or reasoning code, and its
fixed scenarios say nothing about the quality of any agent's judgment.

It uses only the public authenticated HTTP API. It never reads the platform
catalog, spool or evidence files; the only local file it reads is its own
owner-only token file.

```python
from sentry_contract_client import SentryClient, read_token

client = SentryClient("http://127.0.0.1:18080", read_token(".sentry-local/secrets/defender.token"))
caps = client.capabilities()
page = client.events(cursor="", wait=10, types=["escalation.raised"])
```

Conformance scripts live in `conformance/`. They print a JSON report and exit
non-zero when any check fails. They are run by the Go test suite against real
listeners (`internal/api` `TestIndependentPythonClientReadPath`) and by the
qualification harness.

Requirements: Python 3.12 or newer. No third-party packages.
