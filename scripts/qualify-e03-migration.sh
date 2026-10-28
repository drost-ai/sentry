#!/bin/sh
# E03 SC-12 qualification with real binaries: an accepted E02 installation
# is copy-migrated into PostgreSQL, backed up online, lost and restored.
#
# 1. Build the accepted E02 tree (default 7217955, extracted with git
#    archive; no git metadata changes) and let its drostctl create a fresh
#    native installation; run the E01 contract client scenario that ships
#    with it (evidence, incidents, actions, idempotency, audit). Stop it.
# 2. Start an ephemeral PostgreSQL 17 cluster under WORK (its own data
#    directory and loopback port; nothing else is touched) with a schema
#    owner and a runtime role; migrate the destination schema.
# 3. With this tree's sentry-platform: migrate-plan and migrate-apply the
#    stopped E02 bbolt state into a separate destination (new state
#    directory, the PostgreSQL schema). The source catalog's digest is
#    checked before and after: it never changes.
# 4. Serve the destination and check every identifier the E02 scenario
#    recorded (evidence with verified raw bytes, incidents, actions) and
#    the audit history.
# 5. Take an online backup through drostctl's admin API path, add more
#    traffic (lost by design), stop ("lose the node") and restore into new
#    bbolt state; serve it and check the identifiers again. The restore
#    report gives the measured restore time; the recovery point is the
#    snapshot time.
#
# Usage: scripts/qualify-e03-migration.sh WORK [E02_COMMIT]
# WORK must not exist. Reports land in WORK/reports. PostgreSQL binaries:
# SENTRY_POSTGRES_BIN, else pg_config --bindir, else PATH.
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
WORK=$1
E02=${2:-72179553bef951d33b1209ca4efe8ee33e1577bb}
[ ! -e "$WORK" ] || { echo "WORK $WORK exists; choose a new directory" >&2; exit 2; }
mkdir -p "$WORK/e02-src" "$WORK/e02-bin" "$WORK/head-bin" "$WORK/install" "$WORK/reports" "$WORK/pg"
WORK=$(cd "$WORK" && pwd)
stamp() { TZ=America/Los_Angeles date '+%Y-%m-%d %H:%M:%S %Z'; }
free_port() { python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }
PGBIN=${SENTRY_POSTGRES_BIN:-$(pg_config --bindir 2>/dev/null || dirname "$(command -v initdb)")}

echo "[$(stamp)] extract and build E02 $E02"
git archive "$E02" | tar -x -C "$WORK/e02-src"
for b in sentry-platform sentry-gateway sentry-fixture drostctl; do
  (cd "$WORK/e02-src" && go build -o "$WORK/e02-bin/$b" "./cmd/$b")
done
echo "[$(stamp)] build head $(git rev-parse --short HEAD)"
for b in sentry-platform sentry-gateway sentry-fixture drostctl; do
  go build -o "$WORK/head-bin/$b" "./cmd/$b"
done

P=$(free_port); F=$(free_port); I=$(free_port); G=$(free_port); PGPORT=$(free_port)
PROFILE="$WORK/install/profile.json"
python3 -I - "$ROOT/deploy/native/profile.json" "$PROFILE" "$WORK/e02-bin" "$P" "$F" "$I" "$G" <<'EOF'
import json, sys
src, dst, bindir, p, f, i, g = sys.argv[1:]
d = json.load(open(src))
d.update(installation="migrate-e02", bin_dir=bindir)
d["platform"]["listen"] = "127.0.0.1:" + p
d["fixture"].update(listen="127.0.0.1:" + f, introspection_listen="127.0.0.1:" + i)
d["gateway"]["listen"] = "127.0.0.1:" + g
open(dst, "w").write(json.dumps(d, indent=2) + "\n")
EOF
STATE="$WORK/install/.state"

echo "[$(stamp)] E02: plan, apply, start, its E01 contract client scenario"
"$WORK/e02-bin/drostctl" local plan -profile "$PROFILE" -out "$WORK/install/plan-e02.json" > "$WORK/reports/plan-e02.txt"
"$WORK/e02-bin/drostctl" local apply -profile "$PROFILE" -plan "$WORK/install/plan-e02.json"
"$WORK/e02-bin/drostctl" local start -profile "$PROFILE"
python3 -I -B "$WORK/e02-src/clients/python/conformance/e01_scenario.py" --profile "$PROFILE" --drostctl "$WORK/e02-bin/drostctl" --report "$WORK/reports/e01-on-e02.json" > /dev/null
python3 -I - "$PROFILE" > "$WORK/reports/audit-e02.json" <<'EOF'
import json, os, sys, urllib.request
prof = json.load(open(sys.argv[1])); root = os.path.join(os.path.dirname(sys.argv[1]), prof["state_dir"])
tok = open(os.path.join(root, "secrets", "clients", "admin.token")).read().strip()
req = urllib.request.Request("http://" + prof["platform"]["listen"] + "/v1/admin/audit?limit=500", headers={"Authorization": "Bearer " + tok})
print(json.dumps({"entries": len(json.load(urllib.request.urlopen(req))["entries"])}))
EOF
"$WORK/e02-bin/drostctl" local stop -profile "$PROFILE"
SRC_SUM=$(shasum -a 256 "$STATE/platform-state/catalog.db" | cut -d' ' -f1)

echo "[$(stamp)] ephemeral PostgreSQL ($PGBIN, port $PGPORT, data under WORK/pg)"
printf 'owner-%s\n' "$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')" > "$WORK/pg/owner.pw"
printf 'runtime-%s\n' "$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')" > "$WORK/pg/runtime.pw"
chmod 600 "$WORK/pg/owner.pw" "$WORK/pg/runtime.pw"
"$PGBIN/initdb" -D "$WORK/pg/data" -U postgres -A trust --no-instructions > "$WORK/reports/initdb.txt"
# Loopback TCP only: no Unix socket (deep WORK paths exceed its length limit).
"$PGBIN/pg_ctl" -D "$WORK/pg/data" -l "$WORK/pg/server.log" -w -o "-p $PGPORT -c listen_addresses=127.0.0.1 -c unix_socket_directories=''" start > /dev/null
trap '"$PGBIN/pg_ctl" -D "$WORK/pg/data" -m fast stop > /dev/null 2>&1 || true' EXIT
"$PGBIN/psql" -h 127.0.0.1 -p "$PGPORT" -U postgres -d postgres -v ON_ERROR_STOP=1 -q <<EOF
CREATE ROLE sentry_owner LOGIN PASSWORD '$(cat "$WORK/pg/owner.pw")';
CREATE ROLE sentry_runtime LOGIN PASSWORD '$(cat "$WORK/pg/runtime.pw")';
CREATE DATABASE sentry OWNER sentry_owner;
EOF
SECRETS="$STATE/secrets/platform"
printf 'postgres://sentry_owner:%s@127.0.0.1:%s/sentry?sslmode=disable\n' "$(cat "$WORK/pg/owner.pw")" "$PGPORT" > "$SECRETS/pg-owner.dsn"
printf 'postgres://sentry_runtime:%s@127.0.0.1:%s/sentry?sslmode=disable\n' "$(cat "$WORK/pg/runtime.pw")" "$PGPORT" > "$SECRETS/pg-runtime.dsn"
chmod 600 "$SECRETS/pg-owner.dsn" "$SECRETS/pg-runtime.dsn"

# Destination and restore configurations: the E02-generated platform
# configuration with a new state directory (and the PostgreSQL catalog).
CONF="$STATE/config"
python3 -I - "$CONF/platform.json" "$CONF/platform-pg.json" "$CONF/platform-restored.json" <<'EOF'
import json, sys
src, pg, restored = sys.argv[1:]
d = json.load(open(src))
p = dict(d, state_dir="../platform-state-pg", catalog={"backend": "postgresql", "postgresql": {"dsn_file": "../secrets/platform/pg-runtime.dsn", "schema": "sentry_catalog", "allow_insecure_local": True}})
json.dump(p, open(pg, "w"), indent=2)
r = dict(d, state_dir="../platform-state-restored")
json.dump(r, open(restored, "w"), indent=2)
EOF
"$WORK/head-bin/sentry-platform" migrate-catalog -config "$CONF/platform-pg.json" -owner-dsn-file "$SECRETS/pg-owner.dsn" -runtime-role sentry_runtime > "$WORK/reports/migrate-catalog.txt"

echo "[$(stamp)] head: plan and apply the copy migration (source stopped and untouched)"
"$WORK/head-bin/sentry-platform" migrate-plan -config "$CONF/platform.json" -to "$CONF/platform-pg.json" -out "$WORK/install/migration-plan.json" > "$WORK/reports/migration-plan.json"
"$WORK/head-bin/sentry-platform" migrate-apply -plan "$WORK/install/migration-plan.json" > "$WORK/reports/migration-apply.json"
[ "$(shasum -a 256 "$STATE/platform-state/catalog.db" | cut -d' ' -f1)" = "$SRC_SUM" ] || { echo "the source catalog changed" >&2; exit 1; }

check() { # $1 report name
python3 -I - "$PROFILE" "$WORK/reports/e01-on-e02.json" "$WORK/reports/audit-e02.json" > "$WORK/reports/$1.json" <<'EOF'
import json, os, sys
sys.path.insert(0, os.path.join(os.getcwd(), "clients", "python"))
from sentry_contract_client import SentryClient, read_token
prof = json.load(open(sys.argv[1])); rep = json.load(open(sys.argv[2])); audit_before = json.load(open(sys.argv[3]))["entries"]
root = os.path.join(os.path.dirname(sys.argv[1]), prof["state_dir"], "secrets", "clients")
url = "http://" + prof["platform"]["listen"]
reader = SentryClient(url, read_token(os.path.join(root, "reader.token")))
defender = SentryClient(url, read_token(os.path.join(root, "defender.token")))
admin = SentryClient(url, read_token(os.path.join(root, "admin.token")))
out = {"checks": {}}
for k, v in rep["identifiers"].items():
    if isinstance(v, str) and v.startswith("ev1_"):
        raw = reader.raw_access(v, "SC-12 qualification")
        out["checks"]["evidence " + k] = raw["evidence_id"] == v and raw["verified"]
    if isinstance(v, str) and v.startswith("ac_"):
        out["checks"]["action " + k] = defender.action(v)["action_id"] == v
    if isinstance(v, str) and v.startswith("in_"):
        out["checks"]["incident " + k] = defender.incident(v)["incident_id"] == v
audit = admin.request("GET", "/v1/admin/audit", query={"limit": "500"})["entries"]
out["checks"]["audit kept"] = len(audit) >= audit_before
out["passed"] = bool(out["checks"]) and all(out["checks"].values())
print(json.dumps(out, indent=2))
sys.exit(0 if out["passed"] else 1)
EOF
}

serve() { # $1 config
"$WORK/head-bin/sentry-platform" serve -config "$1" > "$WORK/reports/serve-$(basename "$1" .json).log" 2>&1 &
SERVE=$!
python3 -I - "http://127.0.0.1:$P/v1/health" <<'EOF'
import sys, time, urllib.request, urllib.error
for _ in range(100):
    try:
        urllib.request.urlopen(sys.argv[1], timeout=1)
    except urllib.error.HTTPError:
        sys.exit(0)
    except Exception:
        time.sleep(0.1)
        continue
    sys.exit(0)
sys.exit(1)
EOF
}

echo "[$(stamp)] head on PostgreSQL: the E02 identities and audit"
serve "$CONF/platform-pg.json"
check identities-after-migration
echo "[$(stamp)] online backup, then the node is lost (stop; restore into new state)"
python3 -I - "$PROFILE" > "$WORK/reports/backup-manifest.json" <<'EOF'
import json, os, sys, urllib.request
prof = json.load(open(sys.argv[1])); root = os.path.join(os.path.dirname(sys.argv[1]), prof["state_dir"])
tok = open(os.path.join(root, "secrets", "clients", "admin.token")).read().strip()
req = urllib.request.Request("http://" + prof["platform"]["listen"] + "/v1/admin/backups", data=json.dumps({"reason": "SC-12 qualification"}).encode(),
                             headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"}, method="POST")
print(json.dumps(json.load(urllib.request.urlopen(req)), indent=2))
EOF
kill "$SERVE"; wait "$SERVE" 2>/dev/null || true
BACKUP=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["directory"])' "$WORK/reports/backup-manifest.json")
echo "[$(stamp)] restore into new bbolt state"
"$WORK/head-bin/sentry-platform" restore -config "$CONF/platform-restored.json" -backup "$BACKUP" > "$WORK/reports/restore.json"
serve "$CONF/platform-restored.json"
check identities-after-restore
kill "$SERVE"; wait "$SERVE" 2>/dev/null || true
python3 -I - "$WORK/reports" <<'EOF'
import json, os, sys
r = sys.argv[1]
mig = json.load(open(os.path.join(r, "migration-apply.json"))); res = json.load(open(os.path.join(r, "restore.json"))); man = json.load(open(os.path.join(r, "backup-manifest.json")))
summary = {"migration": {k: mig[k] for k in ("result", "entries", "blob_files", "blob_bytes", "records_verified", "duration_ms")},
           "backup": {k: man[k] for k in ("backup_id", "snapshot_at", "journal_head", "blob_files", "duration_ms")},
           "restore": {k: res[k] for k in ("result", "entries", "blob_files", "records_verified", "duration_ms")},
           "identities_after_migration": json.load(open(os.path.join(r, "identities-after-migration.json")))["passed"],
           "identities_after_restore": json.load(open(os.path.join(r, "identities-after-restore.json")))["passed"]}
json.dump(summary, open(os.path.join(r, "summary.json"), "w"), indent=2)
print(json.dumps(summary, indent=2))
EOF
echo "[$(stamp)] done; reports in $WORK/reports, state kept in $WORK/install"
