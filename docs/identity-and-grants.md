# Principals, credentials and standing grants

Implemented in `internal/auth` with HTTP enforcement in `internal/api`.

## Roles

| Role | Created by | Authority | Cannot |
| --- | --- | --- | --- |
| `admin` | Out-of-band bootstrap (one per installation) | Principals, grants, target configuration, recovery, audit | Use public/producer/executor routes; connect from a non-loopback peer unless the platform config sets `admin_allow_non_loopback` |
| `producer` | Admin | Upload blobs and commit records for exactly one target and producer name | Read evidence, act, administer |
| `executor` | Admin | Fetch the desired policy set and acknowledge it for exactly one target | Read evidence, create actions, administer |
| `reader` | Admin | Projected reads within grants; raw reads only with `evidence.raw_read` | Assess or act |
| `defender` | Admin | Reader authority plus assessments, previews and typed actions within grants | Change grants, protected targets or limits; reach admin/producer/executor routes |

The full route-by-role table is generated in [api-reference.md](api-reference.md).
`internal/api` `TestRoleMatrix` calls every registered route anonymously, with
malformed tokens and as every role, and checks that authentication and role
enforcement happen before any handler logic.

## Credentials

- Tokens are `sst_<role>_` + 43 base64url characters (256 bits from
  `crypto/rand`). Only the SHA-256 digest is stored; tokens are returned once
  at creation or rotation and never logged. Listings show a non-secret hint
  (`sst_dfn_` + 4 characters).
- Unknown, malformed, revoked and rotated-away tokens all produce the same
  `401 unauthenticated` body; the response never echoes the token.
- Rotation issues a new token and removes the old digest in one transaction.
  Revocation removes the digest and marks the principal revoked. Both persist
  across restart (`TestCredentialRotationAndRevocationSurviveRestart`,
  `TestPlatformProcessBootstrapAndRestart`).
- Role denials by authenticated principals are written to the audit log.

## Admin bootstrap and recovery (synthetic local instructions)

The platform never generates or prints the admin token. `drostctl local
apply` (PF-10) does the following; the manual equivalent is:

```sh
mkdir -p .sentry-local/secrets && chmod 700 .sentry-local .sentry-local/secrets
# 256-bit token in the documented format, written owner-only:
python3 -c 'import secrets,base64;print("sst_adm_"+base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode())' > .sentry-local/secrets/admin.token
chmod 600 .sentry-local/secrets/admin.token
tr -d '\n' < .sentry-local/secrets/admin.token | shasum -a 256 | cut -c1-64 > .sentry-local/secrets/admin.token.sha256
```

The digest is SHA-256 of the token string without a trailing newline. The platform reads `admin_token_sha256_file` at
start and creates the admin principal if none exists (idempotent for the same
digest; a different digest is refused).

Recovery when the admin token is lost: stop the platform (the catalog lock
guarantees exclusivity), write a new digest file, run
`sentry-platform recover-admin -config platform.json -token-sha256-file
<file>`, update `admin_token_sha256_file` to the new digest and restart. The
old admin token stops authenticating. This requires host access to the state
directory, which is the trust boundary of the local profile.

## Standing grants

An admin issues a grant to a reader or defender principal once. The grant
names targets, capabilities, modes and constraints (maximum duration,
concurrent actions, hourly rate, impact fraction, labeled-benign matches,
insufficient-baseline behavior, minimum evidence durability, maximum evidence
age, maximum predicate size) and an optional validity window.

- Any active grant on a target implies projected reads for that target.
- `evidence.raw_read` is separate from projected access.
- Readers may only hold `evidence.raw_read`; producers, executors and admins
  cannot hold grants.
- A revision supersedes the previous revision; actions citing a superseded
  revision are rejected as `grant_mismatch`. Revocation is immediate and
  persists across restart; it also releases controls owned under the grant
  (wired by the action service).
- `auth.ResolveGrant` distinguishes `no_grant` (forged or another principal's
  grant — indistinguishable), `grant_revoked`, `grant_mismatch` and
  `grant_expired`. Delayed executor revalidation re-runs these checks when the
  policy set is built.
- A correctly granted defender performs any number of valid in-scope requests
  without per-action human approval.

## Transport and bind assumptions

The native profile binds the platform to a loopback address on a port ≥ 1024
(`ValidateListen`); a non-loopback bind requires
`allow_non_loopback_listen` and is meant only for an isolated container
network. Traffic is plain HTTP on loopback unless `tls` is configured with an
operator-supplied certificate. Any local user who can read a token file can act
as that principal; token files are written `0600` under a `0700` directory.
No Kubernetes, cloud IAM or OIDC authority exists in this profile.
