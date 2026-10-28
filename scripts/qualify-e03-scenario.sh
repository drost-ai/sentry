#!/bin/sh
# E03 SC-15 qualification: the independent contract client
# (clients/python/conformance/e03_scenario.py, public HTTP only) completes
# the custody loop on real processes, on the legacy bbolt catalog and on
# the PostgreSQL reference catalog, through
# cmd/drostctl TestE03ScenarioAgainstCustodyFoundation (the operator steps
# between phases: archive made unwritable and restored, full restart).
#
# Usage: scripts/qualify-e03-scenario.sh WORK
# WORK must not exist. Each run's installation lives under WORK/tmp; the
# phase reports land in WORK/reports. PostgreSQL 17 binaries are found as
# the tests find them (SENTRY_POSTGRES_BIN, PATH, the usual locations).
#
# Ownership: the script owns only what it starts under WORK. On exit,
# interrupt (INT, TERM, HUP) or failure it stops every installation it finds
# under WORK/tmp with that installation's own drostctl and profile, so an
# interrupted qualification leaves no servers running; it never signals
# anything else. Evidence and state stay under WORK (nothing is deleted).
# A SIGKILL of the script itself cannot run this; then run
# `scripts/qualify-e03-scenario.sh --stop WORK`.
set -eu
cd "$(dirname "$0")/.."
stop_owned() {
  [ -d "$1/tmp/" ] || return 0
  find "$1/tmp/" -name profile.json -path '*/foundation/profile.json' 2>/dev/null | while read -r profile; do
    bin="$(dirname "$(dirname "$profile")")/bin/drostctl"
    if [ -x "$bin" ] && [ -d "$(dirname "$profile")/.state/run" ]; then
      "$bin" local stop -profile "$profile" >/dev/null 2>&1 || true
      echo "stopped installation $(dirname "$profile")"
    fi
  done
}
if [ "${1:-}" = "--stop" ]; then
  stop_owned "$(cd "$2" && pwd)"
  exit 0
fi
WORK=$1
[ ! -e "$WORK" ] || { echo "WORK $WORK exists; choose a new directory" >&2; exit 2; }
mkdir -p "$WORK/reports"
WORK=$(cd "$WORK" && pwd)
# Installations and test databases live in a short temporary directory
# (PostgreSQL's Unix socket path is limited to about 100 bytes), linked as
# WORK/tmp; it is kept with the reports.
T=$(mktemp -d "${QUALIFY_TMP:-/tmp}/e03q.XXXXXX")
ln -s "$T" "$WORK/tmp"
child=""
on_signal() {
  [ -n "$child" ] && kill -TERM "$child" 2>/dev/null
  stop_owned "$WORK"
  trap - EXIT
  exit 130
}
trap 'stop_owned "$WORK"' EXIT
trap on_signal INT TERM HUP
stamp() { TZ=America/Los_Angeles date '+%Y-%m-%d %H:%M:%S %Z'; }
git rev-parse HEAD > "$WORK/reports/commit.txt"
git status --short > "$WORK/reports/worktree-status.txt"
# The test binary runs as the script's direct child, so a signal reaches
# the test itself.
go test -c -o "$WORK/drostctl.test" ./cmd/drostctl/
status=0
for catalog in bbolt postgresql; do
  echo "[$(stamp)] scenario on $catalog"
  if [ "$catalog" = postgresql ]; then
    set -- SENTRY_TEST_CATALOG=postgresql SENTRY_POSTGRES_REQUIRED=1
  else
    set --
  fi
  # Deterministic deadline: the whole run, including the client's own
  # per-wait deadlines, is bounded by the test timeout.
  # Run as a waited-for child: a signal interrupts the wait at once and the
  # trap stops this test as well as its installation.
  (cd cmd/drostctl && exec env "$@" TMPDIR="$T" SENTRY_E03_REPORT="$WORK/reports/scenario-$catalog.json" \
    "$WORK/drostctl.test" -test.run '^TestE03ScenarioAgainstCustodyFoundation$' -test.count=1 -test.v -test.timeout 20m) > "$WORK/reports/scenario-$catalog.log" 2>&1 &
  child=$!
  wait "$child" || status=1
  child=""
  grep -E -- '--- (PASS|FAIL)|client checks passed' "$WORK/reports/scenario-$catalog.log" || true
done
echo "[$(stamp)] done; reports in $WORK/reports"
exit $status
