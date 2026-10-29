# Integration adapters

An adapter is a reviewed, versioned description of how Sentry fronts one
kind of application: the service port and health path it expects, the
target presets (routes, protected routes and methods, readable headers,
limits, labeled samples), the application settings the operator must make,
and the privileges its integration uses. Adapters contain no code: they
change nothing in the application and run nothing. They ship inside the
release (`drost.sentry.adapter.v1`), and `drostctl profile adapters`
lists the catalog of the release you run.

## Catalog of this release

| Adapter | Kind | Owner | Qualified with | Application settings you make |
| --- | --- | --- | --- | --- |
| `gitea@1` | application | Drost Sentry preview qualification | Gitea 28.1.0 rootless (`docker.io/gitea/gitea:28.1.0-rootless@sha256:b1a90409…953e`) on linux/amd64, customer-qualified on the tuple in the [support matrix](support-matrix.md) (linux/arm64: built and development-tested only, not qualified); service port 3000, health `/api/healthz` | `ROOT_URL` = `https://<hostname>[:<client port>]/`; `COOKIE_SECURE` true |
| `ntfy@1` | application | Drost Sentry preview qualification | ntfy v2.30.0 (`docker.io/binwiederhier/ntfy:v2.30.0@sha256:8563a39d…23f0`) on linux/amd64, customer-qualified on the tuple in the [support matrix](support-matrix.md) (linux/arm64: built and development-tested only, not qualified); service port 8080, health `/v1/health`; JSON, server-sent event and WebSocket subscriptions | `NTFY_BASE_URL` = `https://<hostname>[:<client port>]` |
| `generic-http@1` | application | Drost Sentry | Not qualified with any application: one catch-all route; replace the profile's `target` section with your routes, protected routes and samples | Links, redirects and cookies use the client hostname and `https` |
| `reference-frontdoor@1` | edge | Drost Sentry | The release's own front door and restoration path | — (privileges: publishes the client port on the declared address and the control port on loopback, joins the application network for the restoration path only, owns the edge network, runs unprivileged with a read-only root file system) |

"Qualified with" names the exact application release, image and platform
a recorded qualification run exercised, and at which level (each
adapter's `qualified[].evidence`; the exact host tuples are in the
[support matrix](support-matrix.md)). No combination is
customer-qualified yet: the runs are the builder's.
Other versions of the same application are expected to work when their
HTTP behavior is the same, but are not qualified; `install verify` is the
check on your installation.

## Versions and ownership

- An adapter is identified by `id@version`; a published version never
  changes. Any change to its presets, settings or privileges is a new
  version, reviewed and listed in the release notes.
- The profile names the version it uses and the plan binds that
  adapter's digest. A release that does not carry the named version is
  refused at validation, and a changed adapter shows as changed input in
  the plan: an upgrade never substitutes another adapter or version
  silently. You move to a new adapter version by changing the profile and
  reviewing the plan.
- Fields of the profile's `target` section replace the adapter's preset
  of the same name. Those overrides are yours: they live in your profile,
  survive upgrades, and are your responsibility to keep correct as your
  application changes.

## Applications without an adapter

1. Use `generic-http@1` and write the `target` section for your
   application: its routes (so evidence and controls carry route ids),
   protected routes such as health checks (no control may affect them),
   protected methods, headers whose values are safe to keep readable, and
   labeled benign samples (so previews know legitimate traffic).
2. Prepare and run `drostctl install verify` and your own application
   checks through the client path: sessions and logins, uploads and
   downloads, redirects and generated links, streaming. These are what an
   adapter qualification records.
3. To have it become a catalog adapter, propose a
   `drost.sentry.adapter.v1` document (the format of `drostctl profile
   adapters`) with the exact application release, image digest and
   platforms, and the results of step 2 on a supported host. It is
   reviewed separately; it is never accepted by editing a release.

An application Sentry cannot front in the preview (it terminates TLS
itself, needs non-HTTP protocols, HTTP/3, or several services behind one
hostname) gets a refusal from `drostctl profile draft` or `validate`
naming the reason, not an adapter.
