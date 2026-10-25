#!/bin/sh
# Native local demo of the Sentry foundation: build, plan, apply, start and
# verify, then (if requested) run the independent deterministic contract
# client scenario. Uses only loopback ports from deploy/native/profile.json.
# State, keys, credentials and captured evidence stay in deploy/native/.state.
set -eu
cd "$(dirname "$0")/.."
PROFILE=deploy/native/profile.json
PLAN=deploy/native/.state.plan.json
stamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }

echo "[$(stamp)] build"
make -s build
echo "[$(stamp)] validate and plan"
./bin/drostctl local validate -profile "$PROFILE"
./bin/drostctl local plan -profile "$PROFILE" -out "$PLAN"
echo "[$(stamp)] apply reviewed plan"
./bin/drostctl local apply -profile "$PROFILE" -plan "$PLAN"
rm -f "$PLAN"
echo "[$(stamp)] start"
./bin/drostctl local start -profile "$PROFILE"
echo "[$(stamp)] verify"
./bin/drostctl local verify -profile "$PROFILE"
if [ "${1:-}" = "--scenario" ]; then
  echo "[$(stamp)] independent contract client scenario"
  python3 -I -B clients/python/conformance/e01_scenario.py --profile "$PROFILE" --drostctl ./bin/drostctl
fi
echo "[$(stamp)] running; stop with: ./bin/drostctl local stop -profile $PROFILE"
