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
#   scripts/qualify-aws-provider.sh AUTH.json WORK --execute PRICES   # run, then clean up the run prefix
#   scripts/qualify-aws-provider.sh --rehearse WORK [PRICES] [--ceiling USD]
#                                                             # the same tests against the local
#                                                             # test-only S3/KMS fixture: no AWS call
#
# PRICES are the run's unit prices in USD, required with --execute:
#   --price-put-per-1000 N --price-get-per-1000 N --price-gb-month N --price-kms-per-10000 N
# Every request goes through a meter that estimates the run's cost from
# them and refuses any request (except cleanup) that would take the
# estimate above the authorized spend ceiling, or comes after the run
# window, or beyond the request cap.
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
stamp() { TZ=America/Los_Angeles date '+%Y-%m-%d %H:%M:%S %Z'; }

if [ "${1:-}" = "--rehearse" ]; then
  MODE=--rehearse
  WORK=${2:?usage: --rehearse WORK [prices] [--ceiling USD]}
  shift 2
else
  AUTH=${1:?usage: AUTH.json WORK [--execute prices]}
  WORK=${2:?usage: AUTH.json WORK [--execute prices]}
  MODE=
  if [ "${3:-}" = "--execute" ]; then
    MODE=--execute
    shift 3
  else
    shift 2
  fi
  [ -f "$AUTH" ] || { echo "authorization file $AUTH not found" >&2; exit 2; }
fi
[ ! -e "$WORK" ] || { echo "WORK $WORK exists; choose a new directory" >&2; exit 2; }

PUT= GET= GBM= KMS= CEILING=
while [ $# -gt 0 ]; do
  case $1 in
    --price-put-per-1000) PUT=$2 ;;
    --price-get-per-1000) GET=$2 ;;
    --price-gb-month) GBM=$2 ;;
    --price-kms-per-10000) KMS=$2 ;;
    --ceiling) [ "$MODE" = "--rehearse" ] || { echo "--ceiling is for rehearsals; the authorization sets the ceiling" >&2; exit 2; }; CEILING=$2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
  shift 2
done
positive() { python3 -I -c 'import sys; v = float(sys.argv[1]); sys.exit(0 if v > 0 else 1)' "$1" 2>/dev/null; }

if [ "$MODE" = "--rehearse" ]; then
  # Sample prices (us-east-1 list prices at the time of writing) when none
  # are given: a rehearsal shows the metering, not a quote.
  : "${PUT:=0.005}" "${GET:=0.0004}" "${GBM:=0.023}" "${KMS:=0.03}"
  RUN_ID=run-rehearsal-$(python3 -I -c 'import secrets; print(secrets.token_hex(4))')
  mkdir -p "$WORK/reports"
  WORK=$(cd "$WORK" && pwd)
  echo "[$(stamp)] rehearsal $RUN_ID at $(git rev-parse HEAD) against the local test-only S3/KMS fixture (no AWS call)"
  git rev-parse HEAD > "$WORK/reports/commit.txt"
  status=0
  SENTRY_AWS_QUALIFICATION_REHEARSAL=1 SENTRY_AWS_QUALIFICATION_REHEARSAL_CEILING=$CEILING SENTRY_AWS_QUALIFICATION_RUN=$RUN_ID SENTRY_AWS_QUALIFICATION_REPORT="$WORK/reports" \
    SENTRY_AWS_PRICE_PUT_PER_1000=$PUT SENTRY_AWS_PRICE_GET_PER_1000=$GET SENTRY_AWS_PRICE_GB_MONTH=$GBM SENTRY_AWS_PRICE_KMS_PER_10000=$KMS \
    go test -tags awsqual -count=1 -v -timeout 20m ./internal/awsqual/ > "$WORK/reports/tests.log" 2>&1 || status=$?
  echo "[$(stamp)] rehearsal exit $status"
  grep -E '^(--- (PASS|FAIL|SKIP)|PASS|FAIL|ok|metered|CLEANUP)' "$WORK/reports/tests.log" || true
  exit $status
fi

DIGEST=$(shasum -a 256 "$AUTH" | cut -d' ' -f1)
python3 -I - "$AUTH" <<'EOF'
import datetime, json, re, sys
a = json.load(open(sys.argv[1]))
rfc3339 = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})"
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
    "window_start": lambda v: re.fullmatch(rfc3339, v or "") is not None,
    "window_end": lambda v: re.fullmatch(rfc3339, v or "") is not None,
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
    start = datetime.datetime.fromisoformat(a["window_start"].replace("Z", "+00:00")); end = datetime.datetime.fromisoformat(a["window_end"].replace("Z", "+00:00"))
    if not (start <= now <= end):
        problems.append("outside the authorized run window")
except Exception:
    problems.append("window_start/window_end must be RFC 3339 times with an offset")
if problems:
    print("authorization incomplete or invalid; nothing was run:\n  " + "\n  ".join(problems), file=sys.stderr)
    sys.exit(3)
print("authorization complete: account ****%s, region %s, bucket %s, prefix %s, ceiling USD %s, approved by %s"
      % (a["account_id"][-4:], a["region"], a["bucket"], a["prefix"], a["spend_ceiling_usd"], a["approved_by"]))
EOF
echo "authorization digest: $DIGEST"

if [ "$MODE" != "--execute" ]; then
  echo "validation only: no AWS API was called. To run, set SENTRY_AWS_QUALIFICATION_CONFIRM=$DIGEST and pass --execute with the four --price-* flags."
  exit 0
fi
[ "${SENTRY_AWS_QUALIFICATION_CONFIRM:-}" = "$DIGEST" ] || { echo "SENTRY_AWS_QUALIFICATION_CONFIRM does not match the authorization digest; nothing was run" >&2; exit 4; }
for p in "$PUT" "$GET" "$GBM" "$KMS"; do
  positive "$p" || { echo "--execute needs --price-put-per-1000, --price-get-per-1000, --price-gb-month and --price-kms-per-10000 (positive USD); nothing was run" >&2; exit 2; }
done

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
  SENTRY_AWS_PRICE_PUT_PER_1000=$PUT SENTRY_AWS_PRICE_GET_PER_1000=$GET SENTRY_AWS_PRICE_GB_MONTH=$GBM SENTRY_AWS_PRICE_KMS_PER_10000=$KMS \
  go test -tags awsqual -count=1 -v -timeout 60m ./internal/awsqual/ > "$WORK/reports/tests.log" 2>&1 || status=$?
echo "[$(stamp)] tests exit $status; cleanup (the deleter role removes the run prefix, the observer lists it empty) is part of the test run"
grep -E '^(=== RUN|--- (PASS|FAIL|SKIP)|PASS|FAIL|ok|metered|CLEANUP)' "$WORK/reports/tests.log" || true
exit $status
