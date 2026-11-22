# Protected candidate build and draft promotion

Run both manual dispatches on protected `main` in the private custody repository. Choose the immutable product source commit C, release version, predecessor list and final draft destination before qualification. A reviewed descendant D authenticates the completed gate evidence and exact signed artifacts for C. The promotion jobs reuse those artifacts directly.

## Authority for C and its destination

Set repository variable `RELEASE_CANDIDATE_AUTHORITY` to the exact JSON authorized by the release owner. It has these fields.

| Field | Value |
| --- | --- |
| `format` | `drost.sentry.protected-release-request.v2` |
| `candidate_commit` | The full immutable source commit C |
| `version` | The selected release version without `v` |
| `upgrade_from` | Ordered comma-separated predecessor versions, or the empty string |
| `origin` | `repository` as the exact GitHub `owner/name`, decimal-string `repository_id`, and `workflow` equal to `.github/workflows/release.yml` |
| `destination` | Exact GitHub `repository`, decimal-string `repository_id`, `visibility` of `private` or `public`, and `tag` equal to `v` followed by the selected version |

For the same-repository draft, use the custody repository name and ID and `private`. A public draft names a distinct owner-approved GitHub repository and ID and `public`. Keep the origin private through both dispatches and ongoing unpublished custody. For the public route, the destination owner independently makes the specifically approved exact C available in the destination and provisions the exact tag at C under tag update and deletion protection. Review the disclosure of the source and its history in that repository. The workflow has no source-mirroring or tag-push operation. It checks the destination's stable GitHub identity, visibility, commit object and tag resolution before uploading any bytes. A public draft is still unpublished.

Set `RELEASE_DECISION_TRUST` to the independently verified PEM public key of the owner-approved release authority and `RELEASE_CANDIDATE_AUTHORITY_SIG` to the base64 detached Ed25519 signature of the exact request bytes. Protect `main`, workflow configuration, and environment settings. Retain independent required reviewers and self-review restrictions in `release-build` and `release-publication`. Store the approved official signing key only in `release-build` and provide `RELEASE_TRUST_POLICY` for the actual official publisher. Final licensed content, release notices and upgrade support must be in C before build.

For the public route, configure `RELEASE_DESTINATION_TOKEN` only in protected `release-publication`. It is a short-lived fine-grained credential with Contents write access to the one reviewed destination repository and access to the metadata used for preflight. The last public draft step receives that credential. The same-repository path uses its protected origin job token and needs no destination credential. Other phases and the origin-readback portion of the public job use origin permissions. The destination comes from the signed documents, with no destination name or credentials accepted as dispatch inputs.

## Build and qualify C

From `main` at C, dispatch `release.yml` with the exact `candidate_commit`, `version`, `upgrade_from`, and `publish=false`. The private qualification job verifies the independent request, runs check, race, exclusions and vulnerability gates, and reproduces the named payload. Protected `release-build` rechecks the exact request and C before signing. It verifies official publisher trust, exact installable payload parity, and the original hosted attestations. It retains two separate private Actions artifacts for 30 days.

- `release-VERSION` contains the complete exact signed product distribution and notices.
- `release-authority-VERSION` contains the exact signed build request and signature. On the public route it includes `github-origin-attestations.jsonl`, assembled from the verified hosted attestations for the eight product archives. The separate request attestation stays in private custody.

Use the retained official build for qualification where evidence binds the installed manifest or publisher class. Match actual key/trust, host policy, and source scope. Plan for qualification, independent review and promotion within the private artifact retention window. Qualification and an official signature each leave all product and publication gate decisions open until reviewed evidence closes them.

## Authenticate D and create the draft

Put the new files `docs/release-decisions/vVERSION.json` and `docs/release-decisions/vVERSION.sig` in reviewed descendant D. The independently approved reviewer reopens the actual qualification evidence, validates the required gates, and signs the exact decision bytes. In addition to the C request's candidate, version, predecessors, origin and destination, D contains these fields.

| Field | Value |
| --- | --- |
| `format` | `drost.sentry.public-release-decision.v2` |
| `authority_sha256` | SHA-256 of the exact original protected request bytes |
| `qualification_run` | Earlier successful protected `release.yml` run ID as a decimal string |
| `qualification_attempt` | That run's successful exact attempt as a decimal string |
| `payload_sha256` | The protected proof's reproduced named payload digest |
| `bundle_sha256` | The protected proof's complete exact bundle digest |
| `manifest_sha256` | The exact official signed manifest digest |
| `gate_table_sha256` | SHA-256 of the exact reviewed `docs/release-gates.md` on D |
| `public_provenance_sha256` | Public route only. SHA-256 of the exact retained `github-origin-attestations.jsonl` reviewed for public disclosure |

Only `docs/release-gates.md` and the two new decision files may differ from C. Keep actual independent evidence references and all original gates. Dispatch with the original C, version, and predecessors, with `publish=true`. The gate job verifies D, runs `make release-gates`, and reopens both retained artifacts from the exact earlier origin run and attempt. Both protected draft routes repeat these checks after approval. They confirm the original signed request and reviewed destination match, and verify that the bytes selected for transfer still match the reviewed artifacts. The public route also checks the preexisting tag, passes `--verify-tag`, and sends just the original signed product files and the authorized provenance companion. The private route can create a draft before its tag exists and records the exact C plus immutable private decision and gate links.

## Verify the draft and resume interrupted uploads

The protected job creates an empty draft with a release-note marker derived from the exact signed D decision and its commit. It reads back the destination, tag, source, draft status and numeric release ID before uploading any asset. An existing draft can continue only when those identities and the marker match. Each upload adds one missing file to that exact draft ID. Confirm all remote asset names, sizes and SHA-256 digests, including the public provenance companion when selected, before the step reports success. When GitHub omits an asset digest, the job streams the file from the release asset API and verifies its full size and SHA-256 locally. A complete repeat verifies the remote draft and sends zero writes.

After an interrupted attempt, rerun the gated workflow with exactly the original signed inputs and protected credentials. A foreign, published, or ambiguously named release, an extra asset, or an incomplete or mismatching asset record requires review. The job preserves the recorded state and stops. GitHub can leave an incomplete asset record after a failed upload. Leave the draft under this workflow's exclusive write custody until the successful readback. The workflow serializes its own runs and rechecks the draft before each upload. GitHub's asset API does not offer an atomic draft-state precondition for concurrent external edits or publication.

All drafts stay in their reviewed destination. Final customer distribution remains subject to owner release approval and applicable licensing. A public customer can use `drostctl release verify` with the authentic official trust policy and check each original archive's origin attestation using the companion and independently obtained GitHub attestation trust. The draft notes record the exact attesting workflow, source commit and command. An unavailable retained artifact, a changed run attempt or a destination tag at a different commit requires resolution before draft promotion.
