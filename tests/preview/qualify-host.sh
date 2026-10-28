#!/bin/sh
# E04 CP-15: the preview's qualification suite on one host, from public
# artifacts. Run it on each eligible Linux host of the declared matrix
# (linux/amd64 primary, linux/arm64 secondary); a Docker Desktop or
# emulated host produces development evidence only, and the reports say
# which (host class from drostctl discover).
#
#   tests/preview/qualify-host.sh OUT RELEASE_DIR UPGRADE_RELEASE_DIR TRUST_POLICY DROSTCTL SENTRY_MCP
#
# GITEA_APP_PORT moves the Gitea stand-in's own port (default 13000) and
# NTFY_PORT the port ntfy and its front door share (default 9543) when an
# earlier run's application still holds them.
#
# OUT receives, per run: the environment manifest (drostctl discover), the
# conformance ledgers and reports for Gitea and ntfy (ntfy with the front
# door on the application's own port), the restoration drills, the failure
# matrix, the latency/capture envelope and the client interruption of
# upgrades and rollbacks. Every run is kept, failed ones included. Only resources the runs create are stopped;
# nothing is purged.
set -u
out=${1:?usage: qualify-host.sh OUT RELEASE UPGRADE_RELEASE TRUST_POLICY DROSTCTL SENTRY_MCP}
rel=$2 up=$3 policy=$4 drostctl=$5 mcp=$6
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
stamp() { TZ=America/Los_Angeles date '+%Y-%m-%d %H:%M:%S %Z'; }
run() { name=$1; shift; echo "[$(stamp)] $name"; "$@" >"$out/$name.json" 2>"$out/$name.err"; echo "[$(stamp)] $name exit $?"; }

"$drostctl" version >"$out/drostctl-version.txt" 2>&1
"$drostctl" discover -json >"$out/environment.json"
"$drostctl" release verify -dir "$rel" -policy "$policy" -arch all >"$out/release-verify.json"

# The public journey on both applications, each on its own ports.
# Gitea: the front door on its own port; ntfy: the front door takes over
# the application's own loopback binding (the same port), the topology
# where the cutover and its revert must release the port in order. Both
# revert the cutover, repeat the revert and cut over again.
run conformance-gitea python3 "$here/conformance.py" --drostctl "$drostctl" --mcp "$mcp" --release "$rel" --trust-policy "$policy" \
	--upgrade-release "$up" --app gitea --work "$out/work-gitea" --operator "${OPERATOR:-builder}" --run-class "${RUN_CLASS:-builder_rehearsal}" --keep --revert-drill \
	--app-port "${GITEA_APP_PORT:-13000}"
run conformance-ntfy python3 "$here/conformance.py" --drostctl "$drostctl" --mcp "$mcp" --release "$rel" --trust-policy "$policy" \
	--upgrade-release "$up" --app ntfy --work "$out/work-ntfy" --operator "${OPERATOR:-builder}" --run-class "${RUN_CLASS:-builder_rehearsal}" --keep --revert-drill \
	--listen-host 127.0.0.1 --client-port "${NTFY_PORT:-9543}" --app-port "${NTFY_PORT:-9543}" --staging-port 28543 --control-port 29580 --platform-port 29180 --subnet 10.213.93.0/28
echo "The conformance runs end with an uninstall; the drills below run on a fresh install of each application (--keep leaves the application running)."

# Reinstall each application from its preserved state, joined to an
# isolated client network (the measurements and the two-source check run
# from client containers there, never from the host's own network).
clients=e04q-qualify-clients
docker network inspect "$clients" >/dev/null 2>&1 || docker network create --subnet 10.213.98.0/24 --label ai.drost.sentry.qualification=clients "$clients" >/dev/null
reinstall() {
	w=$out/work-$1
	p=$w/customer-profile.json
	python3 - "$p" "$clients" "$rel" <<'PY'
import json, sys
f, net, rel = sys.argv[1:]
p = json.load(open(f))
p["revision"] += 1
p["release"]["dir"] = rel
p["front_door"]["client_networks"] = [net]
json.dump(p, open(f, "w"), indent=2)
PY
	"$drostctl" install plan -profile "$p" -out "$w/plan-re.json" &&
		"$drostctl" install prepare -profile "$p" -plan "$w/plan-re.json" &&
		"$drostctl" install app-change -profile "$p" -out "$w/change-re.json" &&
		"$drostctl" install cutover -profile "$p" -plan "$w/plan-re.json" -app-change "$w/change-re.json" &&
		"$drostctl" install verify -profile "$p" -client-network "$clients" -client-ips "$2,$3"
}
run reinstall-gitea reinstall gitea 10.213.98.11 10.213.98.12
run reinstall-ntfy reinstall ntfy 10.213.98.13 10.213.98.14

g=$out/work-gitea n=$out/work-ntfy
gca=$g/state/secrets/clients/edge-ca.pem nca=$n/state/secrets/clients/edge-ca.pem
ncert="--client-cert $n/state/secrets/clients/edge-client.crt --client-key $n/state/secrets/clients/edge-client.key"
run drill-gateway-crash-loop-gitea python3 "$here/restoration_drill.py" --drostctl "$drostctl" --profile "$g/customer-profile.json" \
	--operator-key "$g/operator/operator.key" --ca "$gca" --app gitea --app-user qual-admin --app-password synthetic-e04-password --scenario gateway-crash-loop
# shellcheck disable=SC2086
run drill-platform-outage-ntfy python3 "$here/restoration_drill.py" --drostctl "$drostctl" --profile "$n/customer-profile.json" \
	--operator-key "$n/operator/operator.key" --ca "$nca" $ncert --app ntfy --app-user qual-user --app-password synthetic-e04-password --scenario platform-outage
for c in app-restart app-replace certificate-rotation spool-full; do
	run "failure-$c-gitea" python3 "$here/failure_matrix.py" --drostctl "$drostctl" --profile "$g/customer-profile.json" --ca "$gca" --case "$c"
	# shellcheck disable=SC2086
	run "failure-$c-ntfy" python3 "$here/failure_matrix.py" --drostctl "$drostctl" --profile "$n/customer-profile.json" --ca "$nca" $ncert --case "$c"
done
run envelope-gitea python3 "$here/envelope.py" --drostctl "$drostctl" --linux-drostctl "${LINUX_DROSTCTL:-$drostctl}" --profile "$g/customer-profile.json" \
	--client-network "$clients" --client-ip 10.213.98.21 --ca "$gca"
# shellcheck disable=SC2086
run envelope-ntfy python3 "$here/envelope.py" --drostctl "$drostctl" --linux-drostctl "${LINUX_DROSTCTL:-$drostctl}" --profile "$n/customer-profile.json" \
	--client-network "$clients" --client-ip 10.213.98.22 --ca "$nca" $ncert

# Release changes that recreate the front door: three upgrades and three
# rollbacks per application with continuous clients; over 30 s without an
# answer fails (lead decision on CPR-05).
run upgrade-outage-gitea python3 "$here/upgrade_outage.py" --drostctl "$drostctl" --profile "$g/customer-profile.json" --ca "$gca" --to "$up" --back "$rel" --runs 3
# shellcheck disable=SC2086
run upgrade-outage-ntfy python3 "$here/upgrade_outage.py" --drostctl "$drostctl" --profile "$n/customer-profile.json" --ca "$nca" $ncert --to "$up" --back "$rel" --runs 3

# Uninstall, keeping every byte of state and the applications' data.
run uninstall-gitea "$drostctl" install remove -profile "$g/customer-profile.json" -restore-application
run uninstall-ntfy "$drostctl" install remove -profile "$n/customer-profile.json" -restore-application
echo "[$(stamp)] done: $out"
