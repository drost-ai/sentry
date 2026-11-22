#!/bin/sh
# Evaluation bundle from a clean checkout (E04 CP-12). Builds the release
# twice from a fresh clone of the current commit with a throwaway
# local-test key, requires the two builds to be byte-identical, verifies
# the bundle with drostctl against a trust policy that requires build
# provenance, and scans every artifact with the exclusion gate. The output
# is an evaluation bundle signed by a test key: not an official release,
# and nothing is published.
#
#   scripts/release-eval.sh OUTDIR [VERSION] [UPGRADE_FROM]
set -eu
out=${1:?usage: release-eval.sh OUTDIR [VERSION] [UPGRADE_FROM]}
version=${2:-0.0.0-eval}
upgrade_from=${3:-}
# The build runs inside a temporary checkout. Resolve the caller's output
# first so relative paths are not written into the checkout we remove.
case "$out" in
	/*) ;;
	*) out="$PWD/$out" ;;
esac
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
		-publisher local-evaluation -class local-test -policy-out "$work/policy.$build.json" \
		-upgrade-from "$upgrade_from" >"$work/$build.log"
done
# Compare the complete directory in both directions, including the signed
# manifest, rather than accepting additional files in the second build.
if ! diff -qr "$work/a" "$work/b"; then
	echo "release-eval: output differs between two clean builds" >&2
	exit 1
fi
python3 - "$work/policy.a.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1])); p["require_provenance"] = True; p["require_clean_tree"] = True
json.dump(p, open(sys.argv[1], "w"), indent=2)
PY
for arch in amd64 arm64; do
	go run ./cmd/drostctl release verify -dir "$work/a" -policy "$work/policy.a.json" -arch "$arch" >"$work/verify.$arch.json"
done
# Prove that changing the permitted publisher class and key changes the
# signed release envelope without changing any distributable artifact.
go run ./scripts/release -version "$version" -out "$work/customer" -key "$work/customer.key" -new-key \
	-publisher local-customer-comparison -class customer-built -policy-out "$work/policy.customer.json" \
	-upgrade-from "$upgrade_from" >"$work/customer.log"
python3 - "$work" <<'PYTHON'
import hashlib, json, sys, tarfile
from pathlib import Path

work = Path(sys.argv[1])
evaluation, customer = work / "a", work / "customer"
a, b = (json.loads((path / "release-manifest.json").read_bytes()) for path in (evaluation, customer))
if (
    a["source"] != b["source"] or a["version"] != b["version"]
    or a["compatibility"] != b["compatibility"]
    or a["publisher"]["class"] != "local-test" or b["publisher"]["class"] != "customer-built"
    or a["publisher"]["key_id"] == b["publisher"]["key_id"]
    or a["artifacts"] != b["artifacts"]
):
    sys.exit("release-eval: changed publisher class or key changed the artifact identity")
for artifact in a["artifacts"]:
    f = artifact["file"]
    left, right = (path.joinpath(f).read_bytes() for path in (evaluation, customer))
    if left != right or hashlib.sha256(left).hexdigest() != artifact["sha256"]:
        sys.exit("release-eval: published artifact bytes do not match across signing classes: " + f)
roots = json.loads((evaluation / "dependency-inventory.json").read_bytes())["public_ca_roots"]
root_path = "etc/ssl/certs/ca-certificates.crt"
license_path = "licenses/mozilla-ca-roots/MPL-2.0.txt"
notice_path = "licenses/mozilla-ca-roots/SOURCE.txt"
reviewed_images = []
for artifact in a["artifacts"]:
    expected = {item["path"]: item["sha256"] for item in artifact["contents"]}
    if artifact["kind"] != "oci-image":
        if set(expected) & {root_path, license_path, notice_path}:
            sys.exit("release-eval: public roots unexpectedly signed as CLI content")
        continue
    if expected.get(root_path) != roots["sha256"] or expected.get(license_path) != roots["license_sha256"]:
        sys.exit("release-eval: missing reviewed public-roots inventory in " + artifact["file"])
    with tarfile.open(evaluation / artifact["file"], mode="r:") as outer:
        image = json.load(outer.extractfile("blobs/sha256/" + artifact["image"]["manifest_digest"].removeprefix("sha256:")))
        layer, = image["layers"]
        with tarfile.open(fileobj=outer.extractfile("blobs/sha256/" + layer["digest"].removeprefix("sha256:")), mode="r:") as inner:
            for name in (root_path, license_path, notice_path):
                matches = [member for member in inner.getmembers() if member.name == name]
                if len(matches) != 1 or not matches[0].isfile() or matches[0].mode != 0o644 or matches[0].uid != 0 or matches[0].gid != 0:
                    sys.exit("release-eval: missing, duplicate or non-regular image trust data in " + artifact["file"])
                actual = hashlib.sha256(inner.extractfile(matches[0]).read()).hexdigest()
                if actual != expected.get(name):
                    sys.exit("release-eval: signed image trust data differs in " + artifact["file"])
    reviewed_images.append(artifact["file"])
if len(reviewed_images) != 6:
    sys.exit("release-eval: both targets must contain all three reviewed trust stores")
p = json.loads((work / "policy.customer.json").read_bytes())
p["require_clean_tree"] = p["require_provenance"] = True
(work / "policy.customer.json").write_text(json.dumps(p))
p["publishers"][0]["classes"] = ["local-test"]
(work / "policy.wrong-class.json").write_text(json.dumps(p))
(work / "artifact-portability.json").write_text(json.dumps({
    "version": a["version"], "source_commit": a["source"]["commit"],
    "evaluated_classes": ["local-test", "customer-built"], "same_artifact_bytes": True,
    "artifacts": a["artifacts"],
}, indent=2) + "\n")
PYTHON
for arch in amd64 arm64; do
	go run ./cmd/drostctl release verify -dir "$work/customer" -policy "$work/policy.customer.json" -arch "$arch" \
		>"$work/verify.customer.$arch.json"
done
for policy in a wrong-class; do
	if go run ./cmd/drostctl release verify -dir "$work/customer" -policy "$work/policy.$policy.json" -arch amd64 \
		>"$work/refusal.$policy.log" 2>&1; then
		echo "release-eval: accepted a foreign signer or disallowed release class" >&2
		exit 1
	fi
done
python3 - "$work" <<'PYTHON'
from pathlib import Path
import sys
work = Path(sys.argv[1])
if "which the trust policy does not trust" not in (work / "refusal.a.log").read_text():
    sys.exit("release-eval: expected refusal of the foreign signer")
if "is not allowed for publisher" not in (work / "refusal.wrong-class.log").read_text():
    sys.exit("release-eval: expected refusal of the known signer in the wrong class")
PYTHON
go run ./scripts/exclusions -release "$work/a" >"$work/exclusions.json"
mkdir -p "$out"
cp "$work"/a/* "$out"/
cp "$work/policy.a.json" "$out.trust-policy.json"
mkdir -p "$out.reports"
cp "$work/verify.amd64.json" "$work/verify.arm64.json" "$work/exclusions.json" "$out.reports/"
cp "$work/a/release-manifest.json" "$work/a/release-manifest.json.sig" \
	"$work/a/publisher-key.pem" "$work/a/build-provenance.intoto.json" "$out.reports/"
cp "$work/policy.a.json" "$out.reports/evaluation.trust-policy.json"
cp "$work/artifact-portability.json" "$work/verify.customer.amd64.json" "$work/verify.customer.arm64.json" "$out.reports/"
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

echo "release-eval: commit $commit, two clean builds byte-identical, verified (amd64, arm64) with provenance required, cross-class artifact bytes match, exclusions clean: $out"
