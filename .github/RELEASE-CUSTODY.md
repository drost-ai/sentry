# Protected candidate build and publication custody

The release workflow has two manual dispatches on protected `main`. Select one immutable payload source commit C, actual release version and declared predecessor list before product qualification. A subsequent new reviewed decision commit D names the already-qualified complete build. The workflow never rebuilds a product from D.

## Owner inputs before qualification

Configure repository-level `RELEASE_CANDIDATE_AUTHORITY` independently of the person dispatching the workflow. It is a JSON object with `format` equal to `drost.sentry.protected-release-request.v1`, the full `candidate_commit`, `version` and ordered comma-separated `upgrade_from` as strings. Use an empty string for no declared predecessor. The stock release authority on the repository and the independent required reviewers in `release-build` determine who may select and approve these exact inputs. Protect `main` and repository configuration, and retain the environment’s required reviewers and self-review restriction. The workflow rejects input changes and rechecks the same authorization digest in the protected environment before accessing the signing secret. This work supplies no key, trust root, owner approval or real release version.

Supply the approved official signing key only in `release-build` and the independent strict `RELEASE_TRUST_POLICY` for the actual public key. Final licensed content, release notices, supported upgrade paths and any software changes must already be present in C because they affect the distributed bytes. Confidential unpublished bundle custody is the existing private repository. The workflow does not upload unpublished artifacts from a public repository. A public repository without an authorized private custody path cannot use this transfer to promote a later decision. No new custody service is provisioned here.

From `main` at C, dispatch `release.yml` with exact `candidate_commit=C`, the selected `version` and `upgrade_from`, and `publish=false`. The original check, race, exclusion and vulnerability jobs and twice-built local-test payload remain before signing. The protected job signs the officially identified C build, reopens it with independent trust, compares the exact named installable payload with the reproduced one, and verifies all original hosted attestations against C. It records the official manifest, payload, complete bundle, run and attempt. Keep that exact unpublished official bundle in the private artifact store. Artifact retention is 30 days. Plan for actual qualification, independent gate review and publication within that retained artifact custody.

Use the protected official bundle for any evidence that the stock installer binds to the actual installed manifest and publisher class. A verified local-test payload can match component bytes and still cannot supply the official manifest-dependent sizing fit or host-support decision. For those claims the intended release class, support key/trust and actual host/environment authorization must already be available. Issuing an official build does not close a product gate or grant production-use permission.

## Reviewed decision and publication

After genuine qualification and independent evidence review, create a new `docs/release-decisions/vVERSION.json` on `main` in a reviewed descendant D of C. It has exactly the following fields.

| Field | Exact input |
| --- | --- |
| `format` | `drost.sentry.public-release-decision.v1` |
| `candidate_commit` | Full immutable C commit |
| `version` | The version already selected for C |
| `upgrade_from` | The originally selected ordered predecessor list |
| `qualification_run` | The earlier successful original `release.yml` GitHub run ID as a decimal string |
| `qualification_attempt` | That run’s successful exact attempt as a decimal string |
| `payload_sha256` | The prior protected proof’s reproduced named payload digest |
| `bundle_sha256` | The prior protected proof’s exact complete bundle digest |
| `manifest_sha256` | The prior protected proof’s exact official signed manifest digest |

The only paths D may change since C are the reviewed `docs/release-gates.md` and this new per-version decision. Cite actual independent evidence in the gate table and retain all original required gates. Protected `release-publication`, independent review and explicit `publish=true` still apply. C’s archive contains the gate table frozen at build time. The draft release notes link to D’s immutable current reviewed gate table and exact public decision. No packaged file is rewritten to embed them.

Dispatch `publish=true` from D using the same C, version and predecessors. The gate job runs `make release-gates`, verifies the reviewed paths and exact previous run and attempt, downloads the original named bundle and reopens all signed bytes and eight original C attestations. The protected publication job reopens the transferred bundle and all original attestations again before creating the draft release at C. The signing key is absent from these jobs. There is no fallback to a later attempt, different product build, dirty D checkout, locally signed release, changed bundle, or non-main source. If the real artifact is unavailable or the recorded run attempt has changed, preserve that fact for independent review before selecting any genuinely requalified replacement.
