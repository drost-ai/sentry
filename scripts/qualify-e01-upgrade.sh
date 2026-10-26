#!/bin/sh
# E01 -> E02 upgrade qualification with real binaries (EC-13).
#
# 1. Build the accepted E01 tree (default 6463e83, extracted with
#    git archive; no git metadata changes) and let its drostctl create a
#    fresh native installation; run E01's own contract client scenario.
# 2. Stop. Build this tree; review and apply the head's plan on the same
#    state (only the binaries change), start, check that the E01 evidence,
#    incidents and actions are still served, and run the head's E01
#    scenario.
# 3. Migrate the installation to a v2 direct-tls edge profile on the same
#    state; plan, apply, restart, verify the edge properties.
# 4. Stop. State and evidence are kept under WORK.
#
# Usage: scripts/qualify-e01-upgrade.sh WORK [E01_COMMIT]
# WORK must not exist. Reports land in WORK/reports.
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
WORK=$1
E01=${2:-6463e836712c12b157f9e0aa022320edb03a1728}
[ ! -e "$WORK" ] || { echo "WORK $WORK exists; choose a new directory" >&2; exit 2; }
mkdir -p "$WORK/e01-src" "$WORK/e01-bin" "$WORK/head-bin" "$WORK/install" "$WORK/reports"
stamp() { TZ=America/Los_Angeles date '+%Y-%m-%d %H:%M:%S %Z'; }
free_port() { python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }

echo "[$(stamp)] extract and build E01 $E01"
git archive "$E01" | tar -x -C "$WORK/e01-src"
for b in sentry-platform sentry-gateway sentry-fixture drostctl; do
  (cd "$WORK/e01-src" && go build -o "$WORK/e01-bin/$b" "./cmd/$b")
done
echo "[$(stamp)] build head $(git rev-parse --short HEAD)"
for b in sentry-platform sentry-gateway sentry-fixture drostctl; do
  go build -o "$WORK/head-bin/$b" "./cmd/$b"
done

P=$(free_port); F=$(free_port); I=$(free_port); G=$(free_port)
PROFILE="$WORK/install/profile.json"
python3 -I - "$ROOT/deploy/native/profile.json" "$PROFILE" "$WORK/e01-bin" "$P" "$F" "$I" "$G" <<'EOF'
import json, sys
src, dst, bindir, p, f, i, g = sys.argv[1:]
d = json.load(open(src))
d.update(installation="upgrade-e01", bin_dir=bindir)
d["platform"]["listen"] = "127.0.0.1:" + p
d["fixture"].update(listen="127.0.0.1:" + f, introspection_listen="127.0.0.1:" + i)
d["gateway"]["listen"] = "127.0.0.1:" + g
open(dst, "w").write(json.dumps(d, indent=2) + "\n")
EOF

echo "[$(stamp)] E01: plan, apply, start"
"$WORK/e01-bin/drostctl" local plan -profile "$PROFILE" -out "$WORK/install/plan-e01.json" > "$WORK/reports/plan-e01.txt"
"$WORK/e01-bin/drostctl" local apply -profile "$PROFILE" -plan "$WORK/install/plan-e01.json"
"$WORK/e01-bin/drostctl" local start -profile "$PROFILE"
echo "[$(stamp)] E01: its own contract client scenario"
python3 -I -B "$WORK/e01-src/clients/python/conformance/e01_scenario.py" --profile "$PROFILE" --drostctl "$WORK/e01-bin/drostctl" --report "$WORK/reports/e01-on-e01.json" > /dev/null
"$WORK/e01-bin/drostctl" local stop -profile "$PROFILE"

echo "[$(stamp)] head: review the binary change on the E01 state"
python3 -I - "$PROFILE" "$WORK/head-bin" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1])); d["bin_dir"] = sys.argv[2]
open(sys.argv[1], "w").write(json.dumps(d, indent=2) + "\n")
EOF
"$WORK/head-bin/drostctl" local plan -profile "$PROFILE" -out "$WORK/install/plan-head.json" > "$WORK/reports/plan-head.txt"
"$WORK/head-bin/drostctl" local apply -profile "$PROFILE" -plan "$WORK/install/plan-head.json"
"$WORK/head-bin/drostctl" local start -profile "$PROFILE"
"$WORK/head-bin/drostctl" local verify -profile "$PROFILE" > "$WORK/reports/verify-head-v1.json"
echo "[$(stamp)] head: E01 identities still served"
python3 -I - "$PROFILE" "$WORK/reports/e01-on-e01.json" > "$WORK/reports/e01-identities-after-upgrade.json" <<'EOF'
import json, os, sys
sys.path.insert(0, os.path.join(os.getcwd(), "clients", "python"))
from sentry_contract_client import SentryClient, read_token
prof = json.load(open(sys.argv[1])); rep = json.load(open(sys.argv[2]))
state = os.path.join(os.path.dirname(sys.argv[1]), prof["state_dir"], "secrets", "clients")
reader = SentryClient("http://" + prof["platform"]["listen"], read_token(os.path.join(state, "reader.token")))
defender = SentryClient("http://" + prof["platform"]["listen"], read_token(os.path.join(state, "defender.token")))
ids = rep["identifiers"]
out = {"checks": {}}
for k, v in ids.items():
    if isinstance(v, str) and v.startswith("ev1_"):
        out["checks"]["evidence " + k] = reader.observation(v)["evidence_id"] == v
    if isinstance(v, str) and v.startswith("ac_"):
        a = defender.action(v)
        out["checks"]["action " + k] = a["action_id"] == v and a["state"] in ("reverted", "expired", "verified", "applied", "denied", "failed", "superseded")
    if isinstance(v, str) and v.startswith("in_"):
        out["checks"]["incident " + k] = defender.incident(v)["incident_id"] == v
out["passed"] = bool(out["checks"]) and all(out["checks"].values())
print(json.dumps(out, indent=2))
sys.exit(0 if out["passed"] else 1)
EOF
echo "[$(stamp)] head: E01 contract client scenario on the upgraded installation"
python3 -I -B clients/python/conformance/e01_scenario.py --profile "$PROFILE" --drostctl "$WORK/head-bin/drostctl" --report "$WORK/reports/e01-on-head.json" > /dev/null

echo "[$(stamp)] head: migrate to the v2 direct-tls edge profile on the same state"
python3 -I - "$PROFILE" "$ROOT/deploy/edge/direct-tls/profile.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1])); edge = json.load(open(sys.argv[2]))
d["format"] = edge["format"]; d["edge"] = edge["edge"]; d["edge"]["trust"]["rule_id"] = "upgrade-e01"
d["clients"] = edge["clients"]
open(sys.argv[1], "w").write(json.dumps(d, indent=2) + "\n")
EOF
"$WORK/head-bin/drostctl" local plan -profile "$PROFILE" -out "$WORK/install/plan-v2.json" > "$WORK/reports/plan-v2.txt"
"$WORK/head-bin/drostctl" local apply -profile "$PROFILE" -plan "$WORK/install/plan-v2.json"
"$WORK/head-bin/drostctl" local restart -profile "$PROFILE"
"$WORK/head-bin/drostctl" local verify -profile "$PROFILE" > "$WORK/reports/verify-head-v2.json"
"$WORK/head-bin/drostctl" local stop -profile "$PROFILE"
echo "[$(stamp)] done; reports in $WORK/reports, state kept in $WORK/install"
