#!/bin/sh
# Evaluation bundle from a clean checkout (E04 CP-12). Builds the release
# twice from a fresh clone of the current commit with a throwaway
# local-test key, requires the two builds to be byte-identical, verifies
# the bundle with drostctl against a trust policy that requires build
# provenance, and scans every artifact with the exclusion gate. The output
# is an evaluation bundle signed by a test key: not an official release,
# and nothing is published.
#
#   scripts/release-eval.sh OUTDIR [VERSION]
set -eu
out=${1:?usage: release-eval.sh OUTDIR [VERSION]}
version=${2:-0.0.0-eval}
root=$(git rev-parse --show-toplevel)
commit=$(git -C "$root" rev-parse HEAD)
if [ -e "$out" ]; then
	echo "release-eval: $out exists" >&2
	exit 2
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/drost-release-eval.XXXXXX")
trap 'rm -rf "$work"' EXIT
git clone --quiet --no-local "$root" "$work/src"
git -C "$work/src" checkout --quiet --detach "$commit"
cd "$work/src"
for build in a b; do
	go run ./scripts/release -version "$version" -out "$work/$build" -key "$work/test.key" -new-key \
		-publisher local-evaluation -class local-test -policy-out "$work/policy.$build.json" >"$work/$build.log"
done
# Same commit, same key: every file, the manifest and its signature equal.
for f in "$work"/a/*; do
	cmp -s "$f" "$work/b/$(basename "$f")" || { echo "release-eval: $(basename "$f") differs between two clean builds" >&2; exit 1; }
done
python3 - "$work/policy.a.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1])); p["require_provenance"] = True; p["require_clean_tree"] = True
json.dump(p, open(sys.argv[1], "w"), indent=2)
PY
for arch in amd64 arm64; do
	go run ./cmd/drostctl release verify -dir "$work/a" -policy "$work/policy.a.json" -arch "$arch" >"$work/verify.$arch.json"
done
go run ./scripts/exclusions -release "$work/a" >"$work/exclusions.json"
mkdir -p "$out"
cp "$work"/a/* "$out"/
cp "$work/policy.a.json" "$out.trust-policy.json"
mkdir -p "$out.reports"
cp "$work/verify.amd64.json" "$work/verify.arm64.json" "$work/exclusions.json" "$out.reports/"
cp "$work/a/release-manifest.json" "$work/a/release-manifest.json.sig" \
	"$work/a/publisher-key.pem" "$work/a/build-provenance.intoto.json" "$out.reports/"
cp "$work/policy.a.json" "$out.reports/evaluation.trust-policy.json"
python3 - "$out.reports" <<'PYTHON'
import hashlib
from pathlib import Path
import sys

directory = Path(sys.argv[1])
with (directory / "SHA256SUMS").open("x") as inventory:
    for path in sorted(directory.iterdir()):
        if path.name != "SHA256SUMS":
            inventory.write(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n")
PYTHON
go run ./scripts/releaseevidence "$out.reports" "$out.trust-policy.json"

echo "release-eval: commit $commit, two clean builds byte-identical, verified (amd64, arm64) with provenance required, exclusions clean: $out"
