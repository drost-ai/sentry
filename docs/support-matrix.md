# Support matrix

What this release's evidence shows, per platform and per exact host
combination. The [preview contract](preview-contract.md#4-platforms-and-environments)
declares which hosts are *eligible*; this matrix says which of them
anything was actually run on, and at what level. `drostctl discover` and
`drostctl install status` place your host in it (`support`).

- **Built** is not support: the linux/arm64 artifacts are built and
  verified, but nothing has run on a Linux arm64 host.
- **Development-tested** (Docker Desktop) is never support evidence.
- **Builder-qualified** means the full qualification suite
  ([CP-15 record](customer-evidence.md#compose-preview)) passed on that
  exact tuple, run by the builder. Other versions inside the contract's
  ranges, and other distributions, are eligible and unqualified until a
  recorded run covers them.
- **Customer-qualified** needs independently operated installations
  accepted by the lead review. The exact Linux/amd64 tuple below now has
  it; see the [final acceptance record](customer-evidence.md#compose-preview).
- **Capacity** is not part of this matrix. The one configuration with a
  stated load envelope is [`capacity-4c8g-r1`](supported-configuration.md),
  independently accepted for G-11 at runtime `1f831ec` with ordinary HTTP
  and PostgreSQL profile `capacity-4c8g-v2`. Each deployment topology,
  storage provider, hardware tier and retention profile has its own scope.

<!-- BEGIN GENERATED: internal/preview/support.json -->

Support matrix `drost.sentry.support-matrix.v1` for preview contract `2026-11-16.1`.

### Levels

| Level | Meaning |
| --- | --- |
| `built` | Release artifacts are built and verified for the platform. Not evidence that anything runs on it. |
| `eligible` | The host meets the contract's platform and capacity requirements. A combination nobody ran is eligible but unqualified. |
| `development_tested` | Ran on a development host (Docker Desktop). Development evidence only; never a support claim. |
| `builder_qualified` | The full qualification suite passed on this exact tuple, run by the builder. Not yet an independent acceptance. |
| `customer_qualified` | Independently operated installations on this tuple were accepted by the lead review (CP-17). |

### Platforms

| Platform | Built | Development-tested | Qualification |
| --- | --- | --- | --- |
| `linux-amd64` | yes | no | `customer_qualified` |
| `linux-arm64` | yes | yes | **none**: not qualified on any Linux host |

### Tested host tuples

| Tuple | Operating system, kernel | Docker Engine | Compose | Storage | Host classes | Applications | Level | Record |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `linux-amd64/ubuntu-22.04.3/docker-27.3.1/compose-2.24.2` | Ubuntu 22.04.3 LTS, 6.8.0-138-generic | 27.3.1 | 2.24.2 | overlay2 | linux_host, linux_vm | gitea@1: Gitea 28.1.0-rootless, bbolt catalog, client_auth none, availability_preferred; ntfy@1: ntfy v2.30.0, installation-run PostgreSQL 17.11, client_auth require, evidence_required | `customer_qualified` | [docs/customer-evidence.md#compose-preview](customer-evidence.md#compose-preview) |
| `linux-arm64/docker-desktop/docker-20.10.14/compose-2.5.0` | Docker Desktop, 5.10.104-linuxkit | 20.10.14 | 2.5.0 | overlay2 | docker_desktop_vm | gitea@1: Gitea 28.1.0-rootless; ntfy@1: ntfy v2.30.0, installation-run PostgreSQL 17.11 | `development_tested` | [docs/customer-evidence.md#development-host](customer-evidence.md#development-host) |

<!-- END GENERATED -->
