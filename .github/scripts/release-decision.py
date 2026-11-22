"""Verify an immutable protected build request or a separate publication decision."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?\Z", re.ASCII)
COMMIT = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
NUMBER = re.compile(r"[1-9][0-9]{0,19}\Z")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z", re.ASCII)
WORKFLOW = ".github/workflows/release.yml"
REQUEST = "drost.sentry.protected-release-request.v1"
DECISION = "drost.sentry.public-release-decision.v1"
GATES = "docs/release-gates.md"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def parse(data):
    require(0 < len(data) < 1 << 20, "empty or oversized release metadata")

    def unique(pairs):
        values = dict(pairs)
        require(len(pairs) == len(values), "duplicate release metadata field")
        return values

    doc = json.loads(data, object_pairs_hook=unique)
    require(isinstance(doc, dict), "release metadata must be an object")
    return doc


def read_regular(path, limit=1 << 20):
    require(path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode) and
            0 < path.stat().st_size < limit, "release evidence must be an exact bounded regular file")
    return path.read_bytes()


def verify_signature(body, signature, public):
    require(isinstance(public, str) and 0 < len(public) < 256 and len(signature) == 64,
            "provide an independently configured reviewer public key and detached Ed25519 signature")
    rows = public.strip().splitlines()
    require(len(rows) >= 3 and rows[0] == "-----BEGIN PUBLIC KEY-----" and rows[-1] == "-----END PUBLIC KEY-----",
            "release reviewer public key is malformed")
    der = base64.b64decode("".join(rows[1:-1]), validate=True)
    require(len(der) == 44 and der.startswith(bytes.fromhex("302a300506032b6570032100")),
            "release reviewer trust must be an Ed25519 public key")
    with tempfile.TemporaryDirectory(prefix="reviewed-release-") as work:
        base = Path(work)
        key, data, proof = (base / name for name in ("review.pem", "review.json", "review.sig"))
        key.write_text(public.strip() + "\n")
        data.write_bytes(body)
        proof.write_bytes(signature)
        run("openssl", "pkeyutl", "-verify", "-pubin", "-rawin", "-inkey", key, "-in", data, "-sigfile", proof)


def identity(candidate, version, upgrade_from):
    require(matches(COMMIT, candidate) and matches(VERSION, version),
            "provide the full frozen candidate commit and an explicit release version")
    require(isinstance(upgrade_from, str) and len(upgrade_from) <= 2048, "invalid upgrade predecessor list")
    previous = upgrade_from.split(",") if upgrade_from else []
    require(all(matches(VERSION, value) and value != version for value in previous) and len(previous) == len(set(previous)),
            "upgrade predecessors must be distinct explicit versions, in reviewed order")
    return {"candidate_commit": candidate, "version": version, "upgrade_from": upgrade_from}


def authorize(data, reference, github_sha, candidate, version, upgrades, expected=None):
    request = identity(candidate, version, upgrades)
    require(reference == "refs/heads/main" and candidate == github_sha,
            "dispatch the protected candidate build from its exact frozen main commit")
    request = {"format": REQUEST, **request}
    require(parse(data) == request, "independent release authority does not select this exact commit, version and upgrade list")
    observed = hashlib.sha256(json.dumps(request, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    require(expected is None or (matches(DIGEST, expected) and observed == expected),
            "protected build authority differs from the reviewed qualification request")
    return observed


def run(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, **kwargs).stdout


def decision_path(repo, version):
    require(matches(VERSION, version), "invalid reviewed release version")
    return repo / "docs" / "release-decisions" / f"v{version}.json"


def publication(repo, reference, decision_commit, candidate, version, upgrades, reviewer):
    request = identity(candidate, version, upgrades)
    require(reference == "refs/heads/main" and matches(COMMIT, decision_commit) and candidate != decision_commit,
            "publication requires a separate reviewed decision on main")
    require(run("git", "rev-parse", "HEAD", cwd=repo).decode().strip() == decision_commit and
            not run("git", "status", "--porcelain", "--untracked-files=all", cwd=repo),
            "publication decision checkout is not clean or is outside the reviewed commit")
    run("git", "merge-base", "--is-ancestor", candidate, decision_commit, cwd=repo)
    path = decision_path(repo, version)
    signature = path.with_suffix(".sig")
    decision_files = {str(p.relative_to(repo)) for p in (path, signature)}
    changed = run("git", "diff", "--no-renames", "--name-only", "-z", candidate, decision_commit, cwd=repo)
    edited = {item.decode() for item in changed.split(b"\0") if item}
    require(decision_files <= edited <= decision_files | {GATES},
            "publication may change only the reviewed gate table and new decision, since the payload was frozen")
    history = run("git", "diff", "--no-renames", "--diff-filter=A", "--name-only", "-z", candidate, decision_commit,
                  "--", *sorted(decision_files), cwd=repo)
    created = {item.decode() for item in history.split(b"\0") if item}
    require(created == decision_files, "the exact release decision and its signature must be new after the protected build")
    data = read_regular(path)
    verify_signature(data, read_regular(signature, 65), reviewer)
    doc = parse(data)
    fixed = {"format": DECISION, **request}
    names = {"qualification_run", "qualification_attempt", "payload_sha256", "bundle_sha256", "manifest_sha256", "gate_table_sha256"}
    require(doc.keys() == fixed.keys() | names and all(doc[key] == value for key, value in fixed.items()),
            "reviewed decision selects another candidate, version or upgrade list")
    require(all(matches(NUMBER, doc[key]) for key in ("qualification_run", "qualification_attempt")) and
            all(matches(DIGEST, doc[key]) for key in ("payload_sha256", "bundle_sha256", "manifest_sha256", "gate_table_sha256")),
            "invalid exact protected run, attempt or artifact digest")
    require(hashlib.sha256(read_regular(repo / GATES)).hexdigest() == doc["gate_table_sha256"],
            "the separately signed decision does not authenticate the exact reviewed gate table")
    # Gating deliberately reads D's reviewed evidence table. Neither it nor
    # the release decision is written back into C's authenticated files.
    return doc


def original_run(doc, record, repo, decision_run):
    require(matches(REPO, repo) and matches(NUMBER, decision_run) and doc["qualification_run"] != decision_run and
            str(record["id"]) == doc["qualification_run"] and str(record["run_attempt"]) == doc["qualification_attempt"] and
            record["head_sha"] == doc["candidate_commit"] and record["head_branch"] == "main" and
            record["event"] == "workflow_dispatch" and record["path"] in (WORKFLOW, WORKFLOW + "@main", WORKFLOW + "@refs/heads/main") and
            record["repository"]["full_name"] == repo and record["head_repository"]["full_name"] == repo and
            record["repository"]["private"] is True and record["head_repository"]["private"] is True and
            record["status"] == "completed" and record["conclusion"] == "success",
            "artifact must come from the exact successful original protected candidate run and attempt")


def expected_builder(doc, repo):
    require(matches(REPO, repo), "invalid repository")
    return f"hosted-ci:https://github.com/{repo}/{WORKFLOW}@refs/heads/main#{doc['qualification_run']}/{doc['qualification_attempt']}"


def check_bundle(doc, report, repo):
    require(report["class"] == "official" and report["builder"] == expected_builder(doc, repo) and
            report["source_commit"] == doc["candidate_commit"] and report["version"] == doc["version"] and
            all(report[field] == doc[field] for field in ("manifest_sha256", "payload_sha256", "bundle_sha256")),
            "reopened signed candidate or transferred file bytes differ from the publication decision")
    files = [x["name"] for x in report["files"] if x["name"].endswith((".tar", ".tar.gz"))]
    require(len(files) == len(set(files)) == 8 and
            all(name == Path(name).name and matches(re.compile(r"[A-Za-z0-9._-]+\Z"), name) for name in files),
            "official proof did not enumerate the original eight artifact subjects")
    return files


def reopen(doc, repo, decision_run, folder, policy):
    require(matches(REPO, repo), "invalid GitHub publication repository")
    run_record = parse(run("gh", "api", f"repos/{repo}/actions/runs/{doc['qualification_run']}"))
    original_run(doc, run_record, repo, decision_run)
    # This builds only the read-only verifier, never a product package.
    raw = run("go", "run", "./scripts/releaseproof", "-dir", folder, "-policy", policy, "-class", "official",
              "-version", doc["version"], "-upgrade-from", doc["upgrade_from"], "-commit", doc["candidate_commit"],
              "-builder", expected_builder(doc, repo), "-expect-payload", doc["payload_sha256"], "-expect-bundle", doc["bundle_sha256"])
    report = parse(raw)
    for leaf in check_bundle(doc, report, repo):
        run("gh", "attestation", "verify", folder / leaf, "--repo", repo,
            "--signer-workflow", f"{repo}/{WORKFLOW}", "--source-ref", "refs/heads/main",
            "--source-digest", doc["candidate_commit"], "--deny-self-hosted-runners")
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("authorize", "select", "reopen"))
    p.add_argument("--expect-authority")
    p.add_argument("--dir", type=Path)
    p.add_argument("--policy", type=Path)
    args = p.parse_args()
    candidate, version, upgrades = (os.environ[key] for key in ("CANDIDATE", "VERSION", "UPGRADE_FROM"))
    reference, head = os.environ["GITHUB_REF"], os.environ["GITHUB_SHA"]
    reviewer = os.environ.get("RELEASE_DECISION_TRUST", "")
    if args.mode == "authorize":
        body = os.environ.get("RELEASE_CANDIDATE_AUTHORITY", "")
        approved = authorize(body, reference, head, candidate, version, upgrades, args.expect_authority)
        signature = base64.b64decode(os.environ.get("RELEASE_CANDIDATE_AUTHORITY_SIG", ""), validate=True)
        verify_signature(body.encode(), signature, reviewer)
        print(approved)
        return
    doc = publication(Path.cwd().resolve(), reference, head, candidate, version, upgrades, reviewer)
    if args.mode == "select":
        print(json.dumps(doc, sort_keys=True))
    else:
        require(args.dir is not None and args.policy is not None, "select exact transferred bundle and independent strict trust")
        print(json.dumps(reopen(doc, os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_RUN_ID"], args.dir, args.policy), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        print(f"release decision refused: {error}", file=sys.stderr)
        sys.exit(1)
