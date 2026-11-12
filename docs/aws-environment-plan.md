# AWS provider qualification environment plan (SC-17)

This plan is what an AWS account owner reviews and authorizes before Sentry's
S3 archive and KMS key adapters are qualified against real AWS (E03 SC-17).
Until that authorization names every value marked **to authorize** below,
no AWS API is called, and the `aws` profile stays unqualified. Having AWS
credentials somewhere on a machine does not authorize anything.

Sentry never creates, deletes or reconfigures buckets, keys or IAM
resources. The account owner (or their infrastructure tooling) creates the
resources below. Sentry's runner only uses them, within the prefix and
operations listed.

**Status.** The runner and its tests are implemented, and a local
rehearsal against the test-only S3/KMS fixture passes (section 7). The
fixture enforces the policies of section 2. No run against AWS has
happened, so E03-A43 and E03-A44 remain unqualified until one does.

## 1. Values to authorize

| Item | Value | Notes |
| --- | --- | --- |
| AWS account ID | **to authorize** | A sandbox account or isolated test account; not a production account |
| Region | **to authorize** (e.g. `us-west-2`) | One region; multi-region is out of scope |
| Archive bucket | **to authorize** (e.g. `drost-sentry-e03-qual-<account>`) | General purpose, versioning **enabled**, default SSE-S3 for these policies (SSE-KMS needs separately scoped bucket-key permissions and qualification), Block Public Access on, no lifecycle rules on the prefix, Object Lock **off** |
| Resource prefix | **to authorize** (e.g. `sentry-e03-qual/`) | The runner writes only under `<prefix><run-id>/`; `<run-id>` is generated per run |
| Installation | `sentry-e03-qual` (fixed) | The KMS encryption-context value the policies require |
| KMS key | **to authorize** (key ARN) | Symmetric `SYMMETRIC_DEFAULT`, customer managed, created by the owner; Sentry never schedules deletion or changes its policy or state |
| Denial-test KMS key | **to authorize** (key ARN) | A key that none of the four roles may use. The denial case expects `key_unavailable` from it; nobody changes a key during the run |
| IAM roles | Four roles below, created by the owner | Assumed by the runner with `sts:AssumeRole`; trust policy limited to the runner principal |
| Spend ceiling | **to authorize** (suggested USD 5 per run; the runner refuses more than USD 50) | Enforced by the runner's meter (section 4); an AWS Budget alert on the account is recommended |
| Run window | **to authorize** | RFC 3339 start and end times with an offset. Requests after the end are refused, except cleanup |
| Cleanup scope | Objects and versions under `<prefix><run-id>/`; incomplete multipart uploads under it | Never the bucket, other prefixes, keys or roles |
| Who may approve | **to authorize** | The account owner, named |

## 2. Roles and least-privilege policies

`<bucket>`, `<prefix>`, `<key-arn>` and `<installation>` are substituted
from section 1.

**Production and qualification paths.** The platform's archive writes
under one archive prefix: `<archive prefix>seg/`, `manifests/`,
`preserved/` and `preserved-manifests/`. The qualification runner gives
each case its own store prefix, `<prefix><run-id>/<case>/`, so object
statements use `<prefix>*/seg/*` and similar patterns. In an S3 resource
ARN, `*` also matches `/`. A production policy replaces `<prefix>*/` with
the archive prefix.

Bucket-level actions use `s3:prefix` only where AWS supports that condition.
These are the explicit exceptions:
- `ListBucketVersions` and `ListBucket` support a prefix condition.
- `ListBucketMultipartUploads` does **not** support `s3:prefix`. The writer's
  grant below is restricted to the named bucket but can list multipart-upload
  metadata throughout that bucket. The adapter still supplies its configured
  prefix on every request. Use a dedicated installation bucket when other
  installations' upload names must remain private; do not claim IAM prefix
  isolation for this metadata operation.
- `GetBucketVersioning`, `GetLifecycleConfiguration`,
  `GetBucketObjectLockConfiguration` and `GetEncryptionConfiguration` are
  bucket-configuration reads that cannot be prefix-scoped. They are
  read-only.

### 2.1 Archive writer (platform archive and preservation workers)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "WriteSegmentsAndManifests", "Effect": "Allow",
     "Action": ["s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"],
     "Resource": ["arn:aws:s3:::<bucket>/<prefix>*/seg/*", "arn:aws:s3:::<bucket>/<prefix>*/manifests/*",
                  "arn:aws:s3:::<bucket>/<prefix>*/preserved/*", "arn:aws:s3:::<bucket>/<prefix>*/preserved-manifests/*"]},
    {"Sid": "ReadBack", "Effect": "Allow",
     "Action": ["s3:GetObject", "s3:GetObjectVersion"],
     "Resource": ["arn:aws:s3:::<bucket>/<prefix>*"]},
    {"Sid": "ListOwnPrefix", "Effect": "Allow",
     "Action": ["s3:ListBucketVersions", "s3:ListBucket"],
     "Resource": "arn:aws:s3:::<bucket>",
     "Condition": {"StringLike": {"s3:prefix": ["<prefix>*"]}}},
    {"Sid": "ListMultipartBucketMetadata", "Effect": "Allow",
     "Action": ["s3:ListBucketMultipartUploads"],
     "Resource": "arn:aws:s3:::<bucket>"},
    {"Sid": "PreflightReadOnly", "Effect": "Allow",
     "Action": ["s3:GetBucketVersioning", "s3:GetLifecycleConfiguration", "s3:GetBucketObjectLockConfiguration", "s3:GetEncryptionConfiguration"],
     "Resource": "arn:aws:s3:::<bucket>"},
    {"Sid": "DataKeys", "Effect": "Allow",
     "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
     "Resource": "<key-arn>",
     "Condition": {"StringEquals": {"kms:EncryptionContext:installation": "<installation>"}}},
    {"Sid": "DescribeKey", "Effect": "Allow", "Action": ["kms:DescribeKey"], "Resource": "<key-arn>"}
  ]
}
```

Multipart creation, part upload and completion are authorized by
`s3:PutObject`. The writer has no `s3:DeleteObject`,
`s3:DeleteObjectVersion`, `s3:PutBucket*`, `s3:PutLifecycleConfiguration`,
`s3:PutObjectRetention`, `s3:BypassGovernanceRetention`, `kms:CreateKey`,
`kms:ScheduleKeyDeletion`, `kms:DisableKey` or `kms:PutKeyPolicy`, and no
permission on the denial-test key. It cannot write outside the four
object paths, even inside the prefix.

### 2.2 Archive reader (platform read path)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"], "Resource": "arn:aws:s3:::<bucket>/<prefix>*"},
    {"Effect": "Allow", "Action": ["s3:ListBucketVersions"], "Resource": "arn:aws:s3:::<bucket>",
     "Condition": {"StringLike": {"s3:prefix": ["<prefix>*"]}}},
    {"Effect": "Allow", "Action": ["kms:Decrypt"], "Resource": "<key-arn>",
     "Condition": {"StringEquals": {"kms:EncryptionContext:installation": "<installation>"}}}
  ]
}
```

The reader can list versions under the prefix. It cannot write, delete or
generate data keys. S3 may return 403 for a missing object when `ListBucket`
is absent. On that response, the adapter uses a separately authorized version
listing with the exact requested key as its prefix. Only confirmed absence
becomes `not_found`; existing unreadable versions and failed listings keep the
denial. This avoids granting the reader unrestricted bucket listing.

AWS references: [HeadObject permissions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html)
and [S3 actions and supported condition keys](https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html).

### 2.3 Retention deleter (platform retention worker, separate credentials)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["s3:DeleteObjectVersion"], "Resource": "arn:aws:s3:::<bucket>/<prefix>*"},
    {"Effect": "Allow", "Action": ["s3:ListBucketVersions"], "Resource": "arn:aws:s3:::<bucket>",
     "Condition": {"StringLike": {"s3:prefix": ["<prefix>*"]}}}
  ]
}
```

The deleter cannot read or decrypt evidence, cannot bypass governance
retention and cannot delete outside the prefix. The runner's cleanup uses
it.

### 2.4 Qualification observer (runner assertions only)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["s3:ListBucketVersions"], "Resource": "arn:aws:s3:::<bucket>",
     "Condition": {"StringLike": {"s3:prefix": ["<prefix>*"]}}}
  ]
}
```

The runner uses the observer to:
- list the run's versions after each case;
- record the owned-resource manifest before cleanup;
- confirm that a denied operation changed nothing;
- show the prefix empty after cleanup.

It cannot read, write, delete or use keys; the role-separation case checks
that.

## 3. What a run does

Every case runs inside `<prefix><run-id>/<case>/`. The negative cases try
forbidden operations there too, so a permission broader than authorized
can only create objects that cleanup removes. The case then fails and the
observer's listing names them.

| Case (test) | What it proves | Acceptance |
| --- | --- | --- |
| `TestObjectStoreContractOnS3` | The shared object-store contract on S3: conditional create, exact versions, checksums, ranged reads, multipart create, list, complete and abort, and role separation | E03-A43 |
| `TestBucketPreflight` | The bucket's versioning, lifecycle, Object Lock defaults/event holds and encryption metadata read through preflight; the authorized bucket is compatible | E03-A43 |
| `TestKMSKeysAndDenial` | Context-bound data keys. The reader can only decrypt; a data key does not unwrap under another binding; the denial-test key is `key_unavailable`; the authorized key keeps working | E03-A43, E03-A44 |
| `TestRoleSeparation` | Writer: cannot delete, cannot write outside `seg/` or `manifests/`. Reader: cannot write. Deleter and observer: cannot read. Observer: cannot delete. The observer's listing shows that only the written object exists | E03-A44 |
| `TestArchivePipelineOnS3` | The platform's archiver on a real store: 300 synthetic 48 KiB records sealed into 2 segments (single and multipart uploads) under the KMS key, committed with exact versions after read-back, then evicted locally. All are read back through the reader role and verified. Reports local-durable to remote-committed timing | E03-A43 |
| `TestUploadReconciliationOnS3` | An abandoned multipart upload (a crashed attempt) is aborted by the archive's reconciliation | E03-A43 |
| `TestRetentionAndPreservationOnS3` | Two of six records are preserved into new `preserved/` segments under a separate preservation key (a local key ring). Routine retention then deletes the routine segment's exact object and manifest versions with the deleter role. Preserved copies stay readable; the rest read as expired | E03-A44 |

Requests and bytes, from the local rehearsal (`--rehearse`, section 7).
Against AWS, the SDK's retries, role assumption and signing calls add a
few:

| Class | Requests |
| --- | --- |
| PUT, COPY, POST and LIST | about 41 |
| GET, HEAD and other | about 670 (cold reads range-read each record) |
| DELETE (free) | about 19 |
| KMS | about 14 |
| Bytes written | about 26 MB, all deleted at the end |

Then cleanup:
- aborts incomplete uploads under the run prefix (writer);
- deletes every version and delete marker under it (deleter);
- lists it empty (observer).

## 4. Cost estimate and bounds

Price inputs are supplied at run time, because prices vary by region and
change over time:
- `--price-put-per-1000` (USD per 1,000 PUT, COPY, POST or LIST requests);
- `--price-get-per-1000` (USD per 1,000 GET, HEAD or other requests);
- `--price-gb-month` (USD per GB-month stored);
- `--price-kms-per-10000` (USD per 10,000 KMS requests).

`--execute` refuses to start without all four. Every request of every role
goes through the run's meter (`internal/awsqual`). The meter classifies
it, counts it per role, and accrues stored byte-hours from the bytes put.
Before sending a request, it estimates the run's cost with the request
included:
- the requests so far plus this one;
- the storage so far;
- the storage now held, plus the bytes this request writes (a PUT or a
  multipart part), until the end of the window;
- a reserve of 16 LIST-class requests for cleanup.

Admission and reservation are one step under one lock, so concurrent
requests cannot together overshoot. A write of unknown length is refused.
A request that fails after admission stays counted, and a retry is a new
request: the accounting errs high.

Unless the run is cleaning up, it refuses the request when:
- that estimate would exceed the authorized spend ceiling;
- the run window has ended;
- the run has sent 20,000 requests.

A refused request fails its case. Cleanup is always allowed. By default,
cleanup runs even on failure. For private failure diagnosis, the optional
`SENTRY_AWS_QUALIFICATION_STATE_ROOT` must name exactly `WORK/private-state`;
with this option an unsuccessful run retains its owned cloud versions and
local catalogs/keys, recording `failure-retained.json`. Successful runs still
clean up. The owner must account for retained storage and perform scoped
cleanup after evidence capture. This option does not relax any assertion or
permission check. A rehearsal at a USD 0.0002 ceiling refused 32 requests, ended at
an estimated USD 0.00014 and left the prefix empty. At typical list prices
a full run is well under one US cent of requests, plus storage deleted
within minutes. AWS billing is authoritative; the meter's storage figure
is an upper bound.

## 5. Evidence the run produces

`WORK/reports/`:

| File | Contents |
| --- | --- |
| `commit.txt` | The exact code commit |
| `tests.log` | The raw test log |
| `preflight.json` | Bucket configuration as read |
| `kms.json`, `roles.json` | Outcomes, the role-separation versions and anything found broader than authorized |
| `pipeline.json` | Segments and exact versions, timing (p50, p95 and max from local-durable to remote-committed), read sources |
| `uploads.json` | The reconciliation outcome |
| `retention-preservation.json` | Preserved and expired counts, and the deleted versions |
| `owned-resources.json` | Every object version the run wrote, listed by the observer before cleanup |
| `costs.json` | Requests per class and role, bytes, GB-hours, the estimate, the prices, the ceiling and refused requests |
| `cleanup.json` | Aborted uploads and the observer's post-cleanup count (0) |

`WORK` also keeps a copy of the authorization. With the raw log, it names
the account and ARNs; redact them before anything is published.

## 6. What is out of scope or not covered

Out of scope:
- RDS, multi-region availability and replication.
- Provisioning infrastructure (buckets, keys and roles are created by the
  owner).
- Kubernetes and IRSA.
- Production data and real customer keys.

These need a separate authorization and plan.

Not covered by this runner, so they stay qualified only against the
test-only fixture:
- **Object Lock on AWS.** Real lock behavior needs a separate disposable
  bucket with Object Lock enabled at creation, so it is not part of this
  plan. Lock and denial outcomes for retention are covered against the
  fixture (`TestLockedDeniedAndDrift`).
- **KMS access removed and restored on the same key.** That needs an owner
  action during the run. The runner uses a separate key the roles may not
  use, and shows the authorized key unaffected.
- **Process kills at each archive crash window.** These are covered
  against the fixture with real processes
  (`TestArchiveProcessKilledAtEachWindow`).
- **Scale.** The run archives about 14 MiB, not a production volume.

## 7. Runner

The authorization is a file in the format of
[aws-qualification-authorization.example.json](aws-qualification-authorization.example.json)
with every value marked `TO AUTHORIZE` filled in by the account owner.

```sh
scripts/qualify-aws-provider.sh AUTH.json WORK            # validate only: no AWS call
SENTRY_AWS_QUALIFICATION_CONFIRM=<sha256 of AUTH.json> \
scripts/qualify-aws-provider.sh AUTH.json WORK --execute \
  --price-put-per-1000 N --price-get-per-1000 N --price-gb-month N --price-kms-per-10000 N
scripts/qualify-aws-provider.sh --rehearse WORK [--ceiling USD]  # local fixture: no AWS call
```

- **Validation** (the default) checks the file. It refuses placeholders,
  shared role ARNs, a denial-test key equal to the archive key, a ceiling
  above USD 50, window times that are not RFC 3339, and a window that is
  not open. It prints the file's SHA-256 and exits without calling AWS.
- **Execution** needs:
  - that SHA-256 in `SENTRY_AWS_QUALIFICATION_CONFIRM`, so it runs
    exactly the reviewed file;
  - the four prices.

  It runs the `awsqual` test package (`internal/awsqual`, build tag
  `awsqual`) role by role behind the meter, writes only under
  `bucket/prefix/run-id/`, and then cleans up.
- **Rehearsal** runs the same tests against the test-only S3/KMS fixture
  in process. The fixture's four credentials enforce the policies of
  section 2, including the writer's object paths, bucket-level multipart metadata exception,
  missing-object disclosure behavior and KMS context condition. It calls no AWS API, and its reports have the same shape.
  Without price flags it uses sample prices. `--ceiling` lowers the
  ceiling to show a bounded run.

Having AWS credentials on the machine authorizes nothing.


Preflight reads configuration only. Its structured `archive_bucket` report
includes default lock mode/days/years/event holds and server-side encryption
algorithm, KMS key reference, bucket-key setting and blocked encryption types.
Denied reads or malformed configuration refuse dependency preflight before
serving starts. Local archive encryption remains a separate application-key
contract and has no S3 bucket-encryption setting.

API references: [GetObjectLockConfiguration](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectLockConfiguration.html)
and [GetBucketEncryption](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketEncryption.html).
