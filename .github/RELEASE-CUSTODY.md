# Protected candidate build and publication custody

The release workflow has two manual dispatches on protected `main`. Select one immutable payload source commit C, actual release version and declared predecessor list before product qualification. A subsequent new reviewed decision commit D names the already-qualified complete build. The workflow never rebuilds a product from D.

## Owner inputs before qualification

Configure repository-level `RELEASE_CANDIDATE_AUTHORITY` independently of the person dispatching the workflow. It is a JSON object with `format` equal to `drost.sentry.protected-release-request.v1`, the full `candidate_commit`, `version` and ordered comma-separated `upgrade_from` as strings. Use an empty string for no declared predecessor. Configure `RELEASE_DECISION_TRUST` with the independently verified PEM public key of the actual approved release decision authority. Supply the exact request’s base64 detached Ed25519 signature in `RELEASE_CANDIDATE_AUTHORITY_SIG`. The independent authority reviews the exact payload selection and signs the raw request bytes outside the workflow. The required reviewers in `release-build` independently decide whether to approve it. Protect `main` and repository configuration, and retain the environments’ required reviewers and self-review restrictions. The workflow verifies both authorization and its signature before qualification, and verifies the same request again in the protected environment before accessing the signing secret. This work supplies no key, trust root, owner approval or real release version.

Supply the approved official signing key only in `release-build` and the independent strict `RELEASE_TRUST_POLICY` for the actual public key. Final licensed content, release notices, supported upgrade paths and any software changes must already be present in C because they affect the distributed bytes. Confidential unpublished bundle custody is the existing private repository. Both dispatch phases refuse a public destination. Keep the repository private through protected build, independent qualification and draft creation. A public distribution or change of repository visibility needs its own existing release authority. A public-only repository without approved private custody cannot use this workflow. No new custody service is provisioned here.

From `main` at C, dispatch `release.yml` with exact `candidate_commit=C`, the selected `version` and `upgrade_from`, and `publish=false`. The original check, race, exclusion and vulnerability jobs and twice-built local-test payload remain before signing. The protected job signs the officially identified C build, reopens it with independent trust, compares the exact named installable payload with the reproduced one, and verifies all original hosted attestations against C. It records the official manifest, payload, complete bundle, run and attempt. Keep that exact unpublished official bundle in the private artifact store. Artifact retention is 30 days. Plan for actual qualification, independent gate review and publication within that retained artifact custody.

Use the protected official bundle for any evidence that the stock installer binds to the actual installed manifest and publisher class. A verified local-test payload can match component bytes and still cannot supply the official manifest-dependent sizing fit or host-support decision. For those claims the intended release class, support key/trust and actual host/environment authorization must already be available. Issuing an official build does not close a product gate or grant production-use permission.

## Reviewed decision and publication

After genuine qualification and independent evidence review, create a new `docs/release-decisions/vVERSION.json` and its raw adjacent `.sig` on `main` in a reviewed descendant D of C. The authorized independent reviewer signs exact decision bytes after actually reopening the candidate evidence for the original gates. The decision has exactly the following fields.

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
| `gate_table_sha256` | SHA-256 of the exact reviewed `docs/release-gates.md` on D |

The only paths D may change since C are the reviewed `docs/release-gates.md` and this new per-version decision plus its detached signature. Cite actual independent evidence in the gate table and retain all original required gates. Protected `release-publication`, independent review and explicit `publish=true` still apply. C’s archive contains the gate table frozen at build time. The draft release notes link to D’s immutable current reviewed gate table and exact public decision. No packaged file is rewritten to embed them.

Dispatch `publish=true` from D using the same C, version and predecessors. The gate job runs `make release-gates`, verifies the reviewed paths and exact previous run and attempt, downloads the original named bundle and reopens all signed bytes and eight original C attestations. The protected publication job reopens the transferred bundle and all original attestations again before creating the draft release at C. The signing key is absent from these jobs. There is no fallback to a later attempt, different product build, dirty D checkout, locally signed release, changed bundle, or non-main source. If the real artifact is unavailable or the recorded run attempt has changed, preserve that fact for independent review before selecting any genuinely requalified replacement.
