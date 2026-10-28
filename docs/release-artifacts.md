# Release artifacts and verification

A Sentry release is a directory you can copy, mirror or carry offline. It
installs without Go, a source checkout or network access to Drost. Nothing
in it is executed or loaded before its signed manifest verifies under a
trust policy you obtained separately from the download.

## Contents

For release `VERSION`, per architecture (`amd64`, `arm64`):

| File | Holds |
| --- | --- |
| `drost-sentry-cli_VERSION_linux_ARCH.tar.gz` | `drost-sentry-VERSION/bin/drostctl`, `LICENSING.md`, `licenses/` (notices of exactly the modules `drostctl` links, and the Go license) |
| `drost-sentry-runtime_VERSION_linux_ARCH.oci.tar` | Image `drost-sentry-runtime:VERSION-ARCH`: `/sentry/sentry-platform`, `/sentry/sentry-gateway`, `/licenses/` |
| `drost-sentry-edge_VERSION_linux_ARCH.oci.tar` | Image `drost-sentry-edge:VERSION-ARCH`: `/sentry/sentry-frontdoor`, `/sentry/sentry-restoration`, `/licenses/` |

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
| `official` | An official Drost release, signed by Drost's hosted release identity from an authorized hosted build. None exists yet: the hosted signing gate is open, and this repository's tools cannot produce this class |
| `local-test` | An evaluation bundle signed with a local test key. Not an official release or a hosted attestation |
| `customer-built` | Built and signed by the customer from source. Not an official release |

A trust policy lists each accepted publisher key and the classes it may
sign. Accepting an evaluation class is an explicit choice in your policy;
`drostctl release verify` reports the class and what it does and does not
prove.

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
  "allowed_commits": []
}
```

`key_id` is `rk_` plus the first 16 hex digits of the SHA-256 of the
public key and must match it. `require_clean_tree` refuses releases built
from a modified checkout; `allowed_commits`, when set, are the only source
commits accepted. Obtain the policy (or at least the key) through a channel
other than the release download, and compare the key id out of band.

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

Building and signing with a local key is an evaluation path. Official
hosted builds, signing and attestations are a separate, authorized gate
(CP-12); a local signature is never presented as one.
