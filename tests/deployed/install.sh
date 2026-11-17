#!/bin/sh
# Customer installation of capacity-4c8g-r1 for the deployed-topology runs
# (docs/deployed-recovery.md), exactly as rehearsed on the dedicated host on
# 2026-11-16. Run it as the unprivileged installation user (member of the
# docker group), on a host that already has:
#   - the verified release directory and its trust policy;
#   - the systemd slice SLICE (CPUQuota=400%, MemoryMax=8G, MemorySwapMax=0);
#   - the test application (tests/deployed/app) running as Compose project
#     APP_PROJECT, outside the slice.
#
#   install.sh RELEASE_DIR TRUST_POLICY DROSTCTL WORK_DIR APP_PROJECT [SLICE]
#
# Every step is a documented customer step (docs/customer-installation.md).
# The profile is the drafted one with the shipped reference fragment
# (deploy/reference/capacity-4c8g-r1.json) deep-merged, a local archive and
# the resource slice. Nothing here is specific to a test except the inputs.
set -eu
release=${1:?release directory}
policy=${2:?trust policy}
drostctl=${3:?drostctl binary}
work=${4:?work directory}
project=${5:-drost-m4-app}
slice=${6:-drost-sentry-m4.slice}
fragment=$(dirname "$(dirname "$drostctl")")/deploy/reference/capacity-4c8g-r1.json
[ -f "$fragment" ] || fragment=${REFERENCE_FRAGMENT:?set REFERENCE_FRAGMENT to deploy/reference/capacity-4c8g-r1.json}

mkdir -p "$work/keys" "$work/install"
chmod 700 "$work/keys"
cd "$work/install"
[ -f "$work/keys/operator.key" ] || "$drostctl" emergency keygen -key "$work/keys/operator.key" -public "$work/keys/operator.pub"

"$drostctl" profile draft -project "$project" \
	-installation m4 -owner "drost qualification, milestone 4" -hostname m4.sentry.test \
	-release "$release" -trust-policy "$policy" -operator-key "$work/keys/operator.pub" \
	-tls-source local_ca -capture-policy availability_preferred -catalog postgresql \
	-adapter generic-http@1 -listen 127.0.0.1:19443 -out draft-profile.json > draft.txt

python3 -I - "$fragment" "$slice" <<'EOF'
import json, os, sys
def merge(a, b):
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(a.get(k), dict):
            merge(a[k], v)
        else:
            a[k] = v
p = json.load(open("draft-profile.json"))
p["archive"] = {"adapter": "local", "keys": {"provider": "local"}}
merge(p, json.load(open(sys.argv[1])))
p["resources"] = {"cgroup_parent": sys.argv[2]}
fd = os.open("customer-profile.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, (json.dumps(p, indent=2) + "\n").encode())
os.close(fd)
EOF

"$drostctl" profile validate -profile customer-profile.json
"$drostctl" install plan -profile customer-profile.json -out plan.json > plan.txt
"$drostctl" install prepare -profile customer-profile.json -plan plan.json > prepare.log 2>&1
"$drostctl" install app-change -profile customer-profile.json -out change.json > app-change.txt
"$drostctl" install cutover -profile customer-profile.json -plan plan.json -app-change change.json > cutover.log 2>&1
"$drostctl" install verify -profile customer-profile.json > verify.json

# Every Sentry container runs in the slice; the application does not.
for c in $(docker ps --filter label=ai.drost.sentry.installation=m4 --format '{{.Names}}'); do
	pid=$(docker inspect -f '{{.State.Pid}}' "$c")
	case "$(cut -d: -f3 "/proc/$pid/cgroup")" in
	*/"$slice"/*) echo "$c in $slice" ;;
	*) echo "$c is NOT in $slice" >&2; exit 1 ;;
	esac
done
echo "installed and verified: $(python3 -I -c 'import json;print(json.load(open("verify.json"))["passed"])')"
