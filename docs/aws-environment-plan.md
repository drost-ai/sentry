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

## 1. Values to authorize

| Item | Value | Notes |
| --- | --- | --- |
| AWS account ID | **to authorize** | A sandbox account or isolated test account; not a production account |
| Region | **to authorize** (e.g. `us-west-2`) | One region; multi-region is out of scope |
| Archive bucket | **to authorize** (e.g. `drost-sentry-e03-qual-<account>`) | General purpose, versioning **enabled**, default SSE-S3 or SSE-KMS, Block Public Access on, no lifecycle rules on the prefix, Object Lock **off** |
| Lock-test bucket (optional) | **to authorize** or omitted | Only if lock behavior is to be tested: a separate disposable bucket created by the owner with Object Lock enabled at creation (irreversible for that bucket). Tests write only governance-mode retention of ≤1 day on test objects |
| Resource prefix | `sentry-e03-qual/<run-id>/` | Every object the runner writes is under this prefix; `<run-id>` is generated per run |
| KMS key | **to authorize** (key ARN) | Symmetric `SYMMETRIC_DEFAULT`, customer managed, created by the owner; Sentry never schedules deletion or changes its policy |
| Second KMS key (denial tests) | **to authorize** (key ARN) | A key the writer role may use and the owner can disable/re-enable during the denial test, or the test uses a grant revocation instead |
| IAM roles | Four roles below, created by the owner | Assumed by the runner with `sts:AssumeRole`; trust policy limited to the runner principal |
| Spend ceiling | **to authorize** (suggested USD 5 per run) | Estimate below; an AWS Budget alert on the account is recommended |
| Run window | **to authorize** | Date/time range (PT) in which runs may occur |
| Cleanup scope | Objects and versions under the run prefix; incomplete multipart uploads under the run prefix | Never the bucket, other prefixes, keys or roles |
| Who may approve | **to authorize** | The account owner, named |

## 2. Roles and least-privilege policies

`<bucket>`, `<prefix>`, `<key-arn>` and `<installation>` are substituted
from section 1. Where S3 cannot scope an action to a prefix by resource,
the `s3:prefix` condition key is used. These are the narrow exceptions:

- `ListBucketVersions` and `ListBucketMultipartUploads` are bucket-level
  actions.
- `GetBucketVersioning`, `GetLifecycleConfiguration` and
  `GetBucketObjectLockConfiguration` are bucket-configuration reads that
  cannot be prefix-scoped. They are read-only.

### 2.1 Archive writer (platform archive worker)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "WriteSegmentsAndManifests", "Effect": "Allow",
     "Action": ["s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"],
     "Resource": ["arn:aws:s3:::<bucket>/<prefix>seg/*", "arn:aws:s3:::<bucket>/<prefix>manifests/*"]},
    {"Sid": "ReadBack", "Effect": "Allow",
     "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectAttributes", "s3:GetObjectVersionAttributes"],
     "Resource": ["arn:aws:s3:::<bucket>/<prefix>*"]},
    {"Sid": "ListOwnPrefix", "Effect": "Allow",
     "Action": ["s3:ListBucketVersions", "s3:ListBucketMultipartUploads", "s3:ListBucket"],
     "Resource": "arn:aws:s3:::<bucket>",
     "Condition": {"StringLike": {"s3:prefix": ["<prefix>*"]}}},
    {"Sid": "PreflightReadOnly", "Effect": "Allow",
     "Action": ["s3:GetBucketVersioning", "s3:GetLifecycleConfiguration", "s3:GetBucketObjectLockConfiguration", "s3:GetEncryptionConfiguration"],
     "Resource": "arn:aws:s3:::<bucket>"},
    {"Sid": "DataKeys", "Effect": "Allow",
     "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
     "Resource": "<key-arn>",
     "Condition": {"StringEquals": {"kms:EncryptionContext:installation": "<installation>"}}}
  ]
}
```

The writer has no `s3:DeleteObject`, `s3:DeleteObjectVersion`,
`s3:PutBucket*`, `s3:PutLifecycleConfiguration`, `s3:PutObjectRetention`,
`s3:BypassGovernanceRetention`, `kms:CreateKey`, `kms:ScheduleKeyDeletion`,
`kms:DisableKey` or `kms:PutKeyPolicy`. (`kms:DescribeKey` is not
restricted by encryption context; it is read-only.)

### 2.2 Archive reader (platform read path)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"], "Resource": "arn:aws:s3:::<bucket>/<prefix>*"},
    {"Effect": "Allow", "Action": ["kms:Decrypt"], "Resource": "<key-arn>",
     "Condition": {"StringEquals": {"kms:EncryptionContext:installation": "<installation>"}}}
  ]
}
```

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
retention and cannot delete outside the prefix.

### 2.4 Qualification observer (runner assertions only)

Read-only `s3:ListBucketVersions` (prefix condition) and
`s3:GetObjectVersionAttributes` under the prefix, used to check the
expected versions exist after each step. It holds no `kms:*` permission.
The negative tests also use it to confirm that a forbidden operation
attempted by another role left no change.

## 3. Expected writes and operations per run

| Step | Operations (approximate) |
| --- | --- |
| Preflight | 4 bucket-configuration reads, 1 `DescribeKey` |
| Archive 2,000 synthetic records into segments | About 10 segment PUTs (≤ 64 MiB each, ≤ 0.7 GiB total), 10 manifest PUTs, 30 HEAD/GET read-backs, about 10 `GenerateDataKey` and 10 `Decrypt` |
| Multipart and crash reconciliation | 3 multipart uploads of 3 × 16 MiB parts, 1 deliberately abandoned then aborted |
| Conditional and conflict tests | About 20 conditional PUTs (some refused with 412) |
| Exact-version retrieval | About 50 ranged GETs |
| Role-separation negatives | About 10 denied calls (no state change) |
| Key denial and recovery | About 10 KMS calls while access is removed and then restored |
| Lifecycle/lock inspection | Configuration reads; the optional lock bucket gets 2 objects with 1-day governance retention |
| Retention and preservation | Delete about 20 owned versions under the run prefix; preserve 5 records (new segments) |
| Cleanup | Delete every version and delete marker under the run prefix (retention deleter role), abort incomplete uploads under it, and list again to prove the prefix is empty |

## 4. Cost estimate inputs

The runner reports actual request counts and byte-hours. Price inputs are
supplied at run time (`--price-put-per-1000`, `--price-get-per-1000`,
`--price-gb-month`, `--price-kms-per-10000`) rather than embedded, because
prices vary by region and change over time. At typical list prices the
workload above is a few US cents of requests plus storage that is deleted
within the run window. The authorized spend ceiling still applies, and the
runner aborts if its own estimate would exceed it.

## 5. Evidence the run produces

- Exact code commit, adapter configuration (without secrets), the IAM
  policy documents as applied, and the owned-resource manifest (every
  object key and version written).
- For each acceptance case (E03-A43, E03-A44): the requests and the
  provider's responses (status, request IDs, version IDs, checksums), with
  account IDs and ARNs redacted in the public report.
- Explicit raw-versus-remote acknowledgment timing.
- The post-cleanup listing showing the prefix is empty.

## 6. What is out of scope

- RDS, multi-region availability and replication.
- Provisioning infrastructure (buckets, keys and roles are created by the
  owner).
- Kubernetes and IRSA.
- Production data and real customer keys.

These need a separate authorization and plan.

## 7. Runner

The authorization is a file in the format of
[aws-qualification-authorization.example.json](aws-qualification-authorization.example.json)
with every value marked `TO AUTHORIZE` filled in by the account owner.

```sh
scripts/qualify-aws-provider.sh AUTH.json WORK            # validate only: no AWS call
SENTRY_AWS_QUALIFICATION_CONFIRM=<sha256 of AUTH.json> \
scripts/qualify-aws-provider.sh AUTH.json WORK --execute  # run, then clean up the run prefix
```

- **Validation** (the default) checks the file, refuses placeholders,
  shared role ARNs, an archive key equal to the denial-test key, a ceiling
  above USD 50 and a window that is not open. It prints the file's SHA-256
  and exits without calling AWS.
- **Execution** needs that SHA-256 in `SENTRY_AWS_QUALIFICATION_CONFIRM`,
  so it runs exactly the reviewed file. It runs the `awsqual` test package
  (`internal/awsqual`, build tag `awsqual`) role by role, writes only
  under `bucket/prefix/run-id/`, then deletes every version and delete
  marker there and lists the prefix again to show it is empty.
- **Reports** land in `WORK/reports`. `WORK` also keeps a copy of the
  authorization and the raw test log, which name the account and ARNs:
  redact those before anything is published (section 5).

Having AWS credentials on the machine authorizes nothing.
