#!/bin/sh
# E03 SC-17 AWS provider qualification runner (docs/aws-environment-plan.md).
#
# Nothing here runs against AWS without an explicit, complete
# authorization. The authorization file (drost.sentry.aws-qualification-
# authorization.v1, see docs/aws-environment-plan.md section 1) names the
# account, region, bucket, run prefix, KMS keys, the four role ARNs, the
# spend ceiling, the run window, the cleanup scope and the approver.
# Having AWS credentials on this machine authorizes nothing.
#
#   scripts/qualify-aws-provider.sh AUTH.json WORK            # validate only (default): no AWS call
#   SENTRY_AWS_QUALIFICATION_CONFIRM=<digest> \
#   scripts/qualify-aws-provider.sh AUTH.json WORK --execute  # run, then clean up the run prefix
#
# The confirmation value is the SHA-256 of the authorization file printed by
# the validation run: it binds the execution to exactly the reviewed file.
# The runner never creates, deletes or reconfigures buckets, keys or roles;
# it writes and deletes only objects under bucket/<prefix><run-id>/ and
# aborts only uploads under it. Reports land in WORK/reports; WORK keeps
# the authorization and the raw log, which name the account and ARNs, so
# redact them before publishing anything.
set -eu
cd "$(dirname "$0")/.."
AUTH=$1
WORK=$2
MODE=${3:-}
[ -f "$AUTH" ] || { echo "authorization file $AUTH not found" >&2; exit 2; }
[ ! -e "$WORK" ] || { echo "WORK $WORK exists; choose a new directory" >&2; exit 2; }
stamp() { TZ=America/Los_Angeles date '+%Y-%m-%d %H:%M:%S %Z'; }
DIGEST=$(shasum -a 256 "$AUTH" | cut -d' ' -f1)

python3 -I - "$AUTH" <<'EOF'
import datetime, json, re, sys
a = json.load(open(sys.argv[1]))
need = {
    "format": lambda v: v == "drost.sentry.aws-qualification-authorization.v1",
    "account_id": lambda v: re.fullmatch(r"\d{12}", v or "") is not None,
    "region": lambda v: re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", v or "") is not None,
    "bucket": lambda v: re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", v or "") is not None,
    "prefix": lambda v: re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}/", v or "") is not None,
    "kms_key_arn": lambda v: (v or "").startswith("arn:aws:kms:"),
    "denied_kms_key_arn": lambda v: (v or "").startswith("arn:aws:kms:"),
    "writer_role_arn": lambda v: (v or "").startswith("arn:aws:iam::"),
    "reader_role_arn": lambda v: (v or "").startswith("arn:aws:iam::"),
    "deleter_role_arn": lambda v: (v or "").startswith("arn:aws:iam::"),
    "observer_role_arn": lambda v: (v or "").startswith("arn:aws:iam::"),
    "spend_ceiling_usd": lambda v: isinstance(v, (int, float)) and 0 < v <= 50,
    "window_start": lambda v: bool(v),
    "window_end": lambda v: bool(v),
    "approved_by": lambda v: bool((v or "").strip()),
    "cleanup_scope": lambda v: v == "objects, versions and incomplete uploads under bucket/prefix/run-id/ only",
}
problems = [k for k, ok in need.items() if not ok(a.get(k))]
problems += [k + " still holds a placeholder" for k, v in a.items() if isinstance(v, str) and "TO AUTHORIZE" in v]
roles = {a.get(k) for k in ("writer_role_arn", "reader_role_arn", "deleter_role_arn", "observer_role_arn")}
if len(roles) != 4:
    problems.append("the four role ARNs must be distinct")
if a.get("kms_key_arn") == a.get("denied_kms_key_arn"):
    problems.append("the denial-test key must differ from the archive key")
try:
    now = datetime.datetime.now(datetime.timezone.utc)
    start = datetime.datetime.fromisoformat(a["window_start"]); end = datetime.datetime.fromisoformat(a["window_end"])
    if not (start <= now <= end):
        problems.append("outside the authorized run window")
except Exception:
    problems.append("window_start/window_end must be ISO 8601 times with an offset")
if a.get("lock_bucket") and a.get("lock_bucket") == a.get("bucket"):
    problems.append("the lock-test bucket must be a separate disposable bucket")
if problems:
    print("authorization incomplete or invalid; nothing was run:\n  " + "\n  ".join(problems), file=sys.stderr)
    sys.exit(3)
print("authorization complete: account ****%s, region %s, bucket %s, prefix %s, ceiling USD %s, approved by %s"
      % (a["account_id"][-4:], a["region"], a["bucket"], a["prefix"], a["spend_ceiling_usd"], a["approved_by"]))
EOF
echo "authorization digest: $DIGEST"

if [ "$MODE" != "--execute" ]; then
  echo "validation only: no AWS API was called. To run, set SENTRY_AWS_QUALIFICATION_CONFIRM=$DIGEST and pass --execute."
  exit 0
fi
[ "${SENTRY_AWS_QUALIFICATION_CONFIRM:-}" = "$DIGEST" ] || { echo "SENTRY_AWS_QUALIFICATION_CONFIRM does not match the authorization digest; nothing was run" >&2; exit 4; }

mkdir -p "$WORK/reports"
WORK=$(cd "$WORK" && pwd)
RUN_ID=$(python3 -I -c 'import secrets; print("run-" + secrets.token_hex(6))')
echo "[$(stamp)] run $RUN_ID at $(git rev-parse HEAD)"
git rev-parse HEAD > "$WORK/reports/commit.txt"
cp "$AUTH" "$WORK/authorization.json"
# The qualification tests are behind the awsqual build tag: ordinary test
# runs never compile them, so they can never reach AWS by accident.
status=0
SENTRY_AWS_QUALIFICATION_AUTH="$WORK/authorization.json" SENTRY_AWS_QUALIFICATION_RUN="$RUN_ID" SENTRY_AWS_QUALIFICATION_REPORT="$WORK/reports" \
  go test -tags awsqual -count=1 -v -timeout 60m ./internal/awsqual/ > "$WORK/reports/tests.log" 2>&1 || status=$?
echo "[$(stamp)] tests exit $status; cleanup (the deleter role removes the run prefix) is part of the test run"
grep -E '^(=== RUN|--- (PASS|FAIL|SKIP)|PASS|FAIL|ok)' "$WORK/reports/tests.log" || true
exit $status
