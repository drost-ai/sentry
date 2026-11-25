# Release artifacts and verification

A Sentry release is a directory you can copy, mirror or carry offline. It
installs without Go, a source checkout or network access to Drost. Nothing
in it is executed or loaded before its signed manifest verifies under a
trust policy you obtained separately from the download.

## Contents

For release `VERSION`, per architecture (`amd64`, `arm64`):

| File | Holds |
| --- | --- |
| `drost-sentry-cli_VERSION_linux_ARCH.tar.gz` | `drost-sentry-VERSION/bin/drostctl`, `LICENSE`, `NOTICE`, `LICENSING.md`, `licenses/` (notices of exactly the modules `drostctl` links, and the Go license), the public documentation, API description and schemas, and the Kubernetes sensor install kit: `deploy/sensor/` (pinned Tetragon values, EKS IAM documents), `deploy/dependencies/collector-tetragon-v1.7.1.json` (the collector's per-file licenses and obligations) `clients/python/` (the conformance and journey clients), and `deploy/reference/` (the settings of the reference configuration, [supported configuration](supported-configuration.md)) |
| `drost-sentry-runtime_VERSION_linux_ARCH.oci.tar` | Image `drost-sentry-runtime:VERSION-ARCH`: `/sentry/sentry-platform`, `/sentry/sentry-gateway`, `/licenses/` |
| `drost-sentry-edge_VERSION_linux_ARCH.oci.tar` | Image `drost-sentry-edge:VERSION-ARCH`: `/sentry/sentry-frontdoor`, `/sentry/sentry-restoration`, `/licenses/` |
| `drost-sentry-sensor_VERSION_linux_ARCH.oci.tar` | Image `drost-sentry-sensor:VERSION-ARCH`: `/sentry/sentry-sensor` (the Kubernetes node and audit agents), `/licenses/`; deployed by `drostctl sensor` by its manifest digest. Tetragon is not included: customers acquire it from upstream by digest |

And once per release:

| File | Holds |
| --- | --- |
| `release-manifest.json` | `drost.sentry.release-manifest.v1`: version, source commit and whether the tree was clean, toolchain and flags, compatibility (API version, profile and plan formats, catalog schema versions, front door audit format, the optional platform configuration fields its platform reads (`platform_config_features`, for example `frontdoors`; drostctl renders such a field only for a release that lists it, so a rollback never hands an older platform a field it refuses), releases it upgrades from, minimum Docker Engine and Compose), every artifact with its SHA-256, size and executables, every image's config and manifest digests and layer diff IDs, the bound documents, and the publisher (id, class, key id) |
| `release-manifest.json.sig` | Raw 64-byte Ed25519 signature over the exact manifest bytes |
| `publisher-key.pem` | The signing key's public half, for reference only: trust comes from your policy, not from this file |
| `sbom.spdx.json` | SPDX 2.3: every artifact by digest, the Go modules each contains (purl, license) and the Go standard library |
| `dependency-inventory.json` | The reviewed dependency inventory the build enforced ([dependencies](dependencies.md)) |
| `runtime-dependencies.json` | The third-party components installations of this release run (`drost.sentry.dependency-manifest.v1`): each pinned by platform manifest and configuration digest, with licenses, delivery routes and ownership ([dependencies](dependencies.md#runtime-components-of-customer-installations-e04-cp-03)) |

Images are single-layer `scratch` images holding only the static binaries
and license texts; the archives contain both an OCI image layout and the
Docker archive `manifest.json`, so `docker load` reads them on Docker
Engine 20.10 through current releases.

## Publisher classes

| Class | Meaning |
| --- | --- |
| `official` | An official Drost release, signed by Drost's hosted release identity from an authorized hosted build. None exists yet: the hosted signing gates are open ([release gates](release-gates.md) G-04, G-05), and `scripts/release` builds this class only inside the hosted release workflow |
| `local-test` | An evaluation bundle signed with a local test key. Not an official release or a hosted attestation |
| `customer-built` | Built and signed by the customer from source. Not an official release |

A trust policy lists each accepted publisher key and the classes it may
sign. Accepting an evaluation class is an explicit choice in your policy;
`drostctl release verify` reports the class and what it does and does not
prove.

The signed release manifest determines the publisher and release class.
OCI images carry product, source, version and license metadata. An image
digest identifies its bytes. Official status requires verification of the
signed release and its hosted provenance. Evaluation tooling compares the
same source and version across two permitted local publisher classes so
that moving signing authority does not change the published payload.

## Trust policy

```json
{
  "format": "drost.sentry.trust-policy.v1",
  "publishers": [
    {
      "id": "local-evaluation",
      "key_id": "rk_8f6eb25a191ab99e",
      "public_key": "<base64 Ed25519 public key>",
      "classes": ["local-test"],
      "note": "evaluation key of the person who built this bundle"
    }
  ],
  "require_clean_tree": false,
  "allowed_commits": [],
  "require_provenance": true
}
```

`key_id` is `rk_` plus the first 16 hex digits of the SHA-256 of the
public key and must match it. `require_clean_tree` refuses releases built
from a modified checkout; `allowed_commits`, when set, are the only source
commits accepted. `require_provenance` refuses a release without a build
provenance document consistent with its manifest. A publisher's optional
`builders` list names the only builders whose releases its signature is
accepted for, as builder URIs (`local:darwin/arm64`, or for the hosted
workflow `hosted-ci:https://github.com/drost-ai/sentry/.github/workflows/release.yml@refs/heads/main#…`)
matched exactly or, ending in `*`, by prefix. Obtain the policy (or at
least the key) through a channel other than the release download, and
compare the key id out of band.

## Build provenance

Every release carries `build-provenance.intoto.json` (document
`build-provenance`): an in-toto Statement v1 with a SLSA v1 provenance
predicate naming each installable artifact by SHA-256, the source
repository and commit, the Go toolchain and flags, whether the tree was
clean, the version, class and publisher, and the builder. The signed
manifest binds it by digest. `drostctl release verify` checks that it
names exactly the manifest's artifacts and digests, its source commit and
its builder, and reports the result as `provenance`; a changed file fails
its digest, and a statement inconsistent with the manifest is refused
even when every signature verifies.

## Hosted attestations

`drostctl release verify` verifies the publisher's Ed25519 signature
under your trust policy; it does not verify Sigstore-based hosted
attestations. Its report says which kind of trust the verification rests
on (`attestation`): for `local-test` and `customer-built` releases,
"local signature only: no hosted attestation exists". For an official
release, the hosted release workflow also attests the build provenance of
every artifact with GitHub's artifact attestations; verify them with the
GitHub CLI before installing:

```sh
gh attestation verify drost-sentry-runtime_<version>_linux_amd64.oci.tar --repo drost-ai/sentry \
  --signer-workflow drost-ai/sentry/.github/workflows/release.yml
```

No hosted attestation exists yet: the workflow has never run (gate G-05).

## Continuous integration and publication

| Workflow | Runs on | Privileges | Does |
| --- | --- | --- | --- |
| `.github/workflows/ci.yml` | pull requests and pushes to `main` | read-only token, no secrets, no environment | `make check`, `make race`, `make exclusions` (source and history), `make vuln` (pinned govulncheck), `make release-eval` (two clean builds compared, verified with provenance required, artifacts scanned) and keeps the `local-test` evaluation bundle as a 7-day workflow artifact |
| `.github/workflows/release.yml` | started by hand on `main` only (`workflow_dispatch`) | `qualify`: read-only; `build`: protected environment `release-build` (the only holder of the official signing key), `id-token`/`attestations` write for the provenance attestation; `publish`: protected environment `release-publication`, `contents: write` | qualification at the requested version and upgrade list, protected signing, exact payload comparison, artifact scan and hosted attestation verification. Explicit `publish` plus closed gates allows a draft GitHub release after the exact transferred bundle is reverified |

The release owner supplies the independently distributed official trust policy
as the repository variable `RELEASE_TRUST_POLICY`. The hosted checks require
its clean-tree and provenance options. The trust policy originates outside the
release download and is not inferred from its bundled public key.

A protected run with `publish: false` can record reproducibility and hosted
attestation evidence while the gate table is open. Its proof logs identify the
exact source, signed manifest, installable byte hashes and transferred-bundle
digest. The signed attestation subjects can be verified against bytes rebuilt
from the same requested version and predecessors. A private repository retains
the verified bundle for authorized reviewers. In a nonprivate repository the
workflow only uploads the binary bundle after explicit publication is requested
and the gate table passes. Every draft needs the separate release-publication
environment and a fresh recheck of the exact bundle after download.

Every action is pinned by commit (`internal/architecture` checks the
pins, the absence of `pull_request_target` and other privileged triggers,
secret and write placement, and that workflow inputs never reach a shell
script except through environment variables, with negative controls).
Neither workflow has run on a hosted runner as part of this preview:
their results are `not_evaluated`, and only the same make targets were
exercised locally.

## Verify and install

1. **Bootstrap the CLI with OpenSSL.** Before any Sentry binary is
   trusted, check the manifest signature with your trusted public key (as
   PEM) and the CLI archive's digest against the manifest:

   ```sh
   openssl pkeyutl -verify -pubin -inkey trusted-publisher.pem -rawin \
     -in release-manifest.json -sigfile release-manifest.json.sig
   grep -A3 '"file": "drost-sentry-cli_VERSION_linux_amd64.tar.gz"' release-manifest.json  # note the sha256
   sha256sum drost-sentry-cli_VERSION_linux_amd64.tar.gz
   tar -xzf drost-sentry-cli_VERSION_linux_amd64.tar.gz
   ```

2. **Verify the whole release** with the extracted `drostctl` and your
   policy. It checks the signature, the class, the source rules, the
   manifest's structure and every file for the Docker engine's
   architecture (or `-arch all`):

   ```sh
   drost-sentry-VERSION/bin/drostctl release verify -dir . -policy trust-policy.json
   ```

3. **Load the images.** `load` verifies again, re-checks each image
   archive right before loading it, loads it, and confirms the engine
   holds exactly the released image (its ID is the config or manifest
   digest, its layers are the released diff IDs, its architecture
   matches):

   ```sh
   drost-sentry-VERSION/bin/drostctl release load -dir . -policy trust-policy.json
   ```

Refusals, all before anything runs or loads: a manifest signed by a key
the policy does not trust, a signature that does not verify over the exact
bytes, a class the policy does not allow for that key, an `official` class
from anything but hosted CI, unknown manifest fields, a file whose digest
or size differs, file names with path components, a release without
artifacts for the engine's architecture, a commit outside
`allowed_commits` and a modified tree under `require_clean_tree`.

## Building a release

From a clean checkout at the commit to release, with the Go toolchain in
`go.mod`:

```sh
go run ./scripts/release -version 0.4.0-preview.1 -out dist/0.4.0-preview.1 \
  -key ~/.drost-sentry/release.key -new-key -publisher my-evaluation -class local-test \
  -policy-out dist/trust-policy.json
```

The builder compiles static binaries (`CGO_ENABLED=0`, `-trimpath`, no
build ID, version and VCS revision embedded) for both architectures,
refuses any linked module that `deploy/dependencies/inventory.json` has
not reviewed, copies each linked module's license and notice files from
the module cache at the exact version, and writes archives with fixed
ownership and the commit's timestamp. Building twice from the same commit
with the same toolchain yields byte-identical artifacts and manifest. The
trust policy is written outside the release directory; give it to
installers separately. The signing key never leaves the builder.

`make release-eval OUT=dir` does this from a fresh clone of the current
commit with a throwaway test key: it builds twice, requires every file to
be byte-identical, verifies both architectures with `drostctl release
verify` under a policy that requires provenance and a clean tree, and
scans every artifact (and every image layer) with the exclusion gate
(`scripts/exclusions`: planning material, raw state, keys and tokens,
private agent code, AI-provider modules).

Building and signing with a local key is an evaluation path. Official
hosted builds, signing and attestations run only in the release workflow
behind the gates in [release-gates.md](release-gates.md); a local
signature is never presented as one.
