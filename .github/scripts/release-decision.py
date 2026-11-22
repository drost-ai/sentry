"""Verify a protected build request, independently reviewed promotion, or gated draft."""
import argparse
import binascii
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
REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z", re.ASCII)
LEAF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
WORKFLOW = ".github/workflows/release.yml"
REQUEST = "drost.sentry.protected-release-request.v2"
DECISION = "drost.sentry.public-release-decision.v2"
GATES = "docs/release-gates.md"
TOKENS = {"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "RELEASE_DESTINATION_TOKEN"}
PUBLIC_PROOF = "github-origin-attestations.jsonl"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def decode(data):
    require(0 < len(data) < 16 << 20, "empty or oversized release metadata")

    def unique(pairs):
        values = dict(pairs)
        require(len(pairs) == len(values), "duplicate release metadata field")
        return values

    return json.loads(data, object_pairs_hook=unique)


def parse(data):
    doc = decode(data)
    require(isinstance(doc, dict), "release metadata must be an object")
    return doc


def canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_regular(path, limit=1 << 20):
    require(path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode) and
            0 < path.stat().st_size < limit, "release evidence must be an exact bounded regular file")
    return path.read_bytes()


def artifact_hash(path):
    require(path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode), "release asset is not exact regular data")
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def stamp(path, raw):
    with path.open("xb") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(raw)


def sterile_environment():
    return {key: value for key, value in os.environ.items() if key not in TOKENS}


def run(*args, **kwargs):
    kwargs.setdefault("env", sterile_environment())
    return subprocess.run(args, check=True, capture_output=True, **kwargs).stdout


def github(*args, credential="GH_TOKEN"):
    token = os.environ.get(credential)
    require(token, "missing scoped GitHub credential for the selected route")
    env = sterile_environment() | {"GH_TOKEN": token, "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1"}
    return run("gh", *args, env=env)


def api(path, credential="GH_TOKEN"):
    return decode(github("api", "--hostname", "github.com", "--method", "GET", path, credential=credential))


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


def checked_origin(repo, repo_id, workflow, workflow_sha, head, host):
    require(matches(REPO, repo) and matches(NUMBER, repo_id) and host == "https://github.com" and
            workflow == f"{repo}/{WORKFLOW}@refs/heads/main" and workflow_sha == head,
            "the custody workflow, its immutable source or repository identity differs")
    return {"repository": repo, "repository_id": repo_id, "workflow": WORKFLOW}


def checked_destination(value, origin, version):
    require(isinstance(value, dict) and value.keys() == {"repository", "repository_id", "visibility", "tag"} and
            matches(REPO, value["repository"]) and matches(NUMBER, value["repository_id"]) and
            value["tag"] == "v" + version,
            "invalid signed draft destination, repository ID or exact tag")
    same = value["repository"] == origin["repository"] and value["repository_id"] == origin["repository_id"]
    distinct = value["repository"].casefold() != origin["repository"].casefold() and value["repository_id"] != origin["repository_id"]
    require((same and value["visibility"] == "private") or (distinct and value["visibility"] == "public"),
            "choose the original private repository or a distinct authorized public destination")
    return value


def request(data, expected, origin):
    doc = parse(data)
    require(doc == {"format": REQUEST, **expected, "origin": origin,
                    "destination": checked_destination(doc["destination"], origin, expected["version"])},
            "independent release authority does not select this exact custody, destination, commit, version and upgrade list")
    return doc


def authorize(data, reference, github_sha, candidate, version, upgrades, origin, expected=None):
    names = identity(candidate, version, upgrades)
    require(reference == "refs/heads/main" and candidate == github_sha,
            "dispatch the protected candidate build from its exact frozen main commit")
    request(data, names, origin)
    observed = digest(data)
    require(expected is None or (matches(DIGEST, expected) and observed == expected),
            "protected build authority differs from the reviewed qualification request")
    return observed


def decision_path(repo, version):
    require(matches(VERSION, version), "invalid reviewed release version")
    return repo / "docs" / "release-decisions" / f"v{version}.json"


def publication(repo, reference, decision_commit, candidate, version, upgrades, reviewer, origin):
    selected = identity(candidate, version, upgrades)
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
    fixed = {"format": DECISION, **selected, "origin": origin}
    target = checked_destination(doc["destination"], origin, version)
    hashes = ("authority_sha256", "payload_sha256", "bundle_sha256", "manifest_sha256", "gate_table_sha256")
    if target["visibility"] == "public":
        hashes += ("public_provenance_sha256",)
    names = {"destination", "qualification_run", "qualification_attempt", *hashes}
    require(doc.keys() == fixed.keys() | names and all(doc[key] == value for key, value in fixed.items()),
            "reviewed decision selects another origin, candidate, version or upgrade list")
    require(all(matches(NUMBER, doc[key]) for key in ("qualification_run", "qualification_attempt")) and
            all(matches(DIGEST, doc[key]) for key in hashes), "invalid exact protected run, attempt or artifact digest")
    require(digest(read_regular(repo / GATES)) == doc["gate_table_sha256"],
            "the separately signed decision does not authenticate the exact reviewed gate table")
    return doc


def repository_matches(record, name, repo_id, privacy):
    return (isinstance(record, dict) and record.get("full_name") == name and
            str(record.get("id")) == repo_id and record.get("private") is privacy)


def original_run(doc, record, decision_run):
    repo = doc["origin"]["repository"]
    repo_id = doc["origin"]["repository_id"]
    require(matches(NUMBER, decision_run) and doc["qualification_run"] != decision_run and
            str(record["id"]) == doc["qualification_run"] and str(record["run_attempt"]) == doc["qualification_attempt"] and
            record["head_sha"] == doc["candidate_commit"] and record["head_branch"] == "main" and
            record["event"] == "workflow_dispatch" and record["path"] in (WORKFLOW, WORKFLOW + "@main", WORKFLOW + "@refs/heads/main") and
            repository_matches(record["repository"], repo, repo_id, True) and repository_matches(record["head_repository"], repo, repo_id, True) and
            record["status"] == "completed" and record["conclusion"] == "success",
            "artifact must come from the exact successful original protected candidate run and attempt")


def expected_builder(doc):
    repo = doc["origin"]["repository"]
    return f"hosted-ci:https://github.com/{repo}/{WORKFLOW}@refs/heads/main#{doc['qualification_run']}/{doc['qualification_attempt']}"


def check_bundle(doc, report):
    require(report["class"] == "official" and report["builder"] == expected_builder(doc) and
            report["source_commit"] == doc["candidate_commit"] and report["version"] == doc["version"] and
            all(report[field] == doc[field] for field in ("manifest_sha256", "payload_sha256", "bundle_sha256")),
            "reopened signed candidate or transferred file bytes differ from the publication decision")
    files = [x["name"] for x in report["files"] if x["name"].endswith((".tar", ".tar.gz"))]
    require(len(files) == len(set(files)) == 8 and all(matches(LEAF, name) for name in files),
            "official proof did not enumerate the original eight artifact subjects")
    return files


def retained_authority(doc, directory, reviewer):
    path = directory / "authorization.json"
    raw = read_regular(path)
    require(digest(raw) == doc["authority_sha256"], "reviewed decision does not bind the original build authorization")
    verify_signature(raw, read_regular(path.with_suffix(".sig"), 65), reviewer)
    selected = identity(doc["candidate_commit"], doc["version"], doc["upgrade_from"])
    require(request(raw, selected, doc["origin"])["destination"] == doc["destination"],
            "reviewed destination differs from the original protected build authorization")
    names = {"authorization.json", "authorization.sig"}
    if doc["destination"]["visibility"] == "public":
        names.add(PUBLIC_PROOF)
    require({p.name for p in directory.iterdir()} == names, "protected candidate authorization has an unexpected inventory")
    return path


def attest(doc, subject, output_bundle=False, local_bundle=None):
    repo = doc["origin"]["repository"]
    args = ("attestation", "verify", subject, "--hostname", "github.com", "--repo", repo,
            "--signer-workflow", f"{repo}/{WORKFLOW}", "--source-ref", "refs/heads/main",
            "--source-digest", doc["candidate_commit"], "--signer-digest", doc["candidate_commit"], "--deny-self-hosted-runners")
    if local_bundle is not None:
        args += ("--bundle", local_bundle)
    if not output_bundle:
        github(*args)
        return None
    verified = decode(github(*args, "--format", "json"))
    require(isinstance(verified, list) and verified, "no verified public provenance companion")
    # Use only a bundle returned by successful verification for the exact
    # origin, workflow and source above. Never export the raw API search set.
    bundles = []
    for row in verified:
        attestation = row["attestation"]
        bundle = attestation.get("bundle", attestation)
        require(isinstance(bundle, dict) and {"mediaType", "verificationMaterial", "dsseEnvelope"} <= bundle.keys(),
                "unexpected verified attestation bundle")
        bundles.append(canonical(bundle))
    return min(bundles)


def capture_provenance(folder, authorization_dir, expected, origin, reviewer):
    authorization = authorization_dir / "authorization.json"
    raw = read_regular(authorization)
    verify_signature(raw, read_regular(authorization.with_suffix(".sig"), 65), reviewer)
    doc = request(raw, expected, origin)
    attest(doc, authorization)
    subjects = sorted(p for p in folder.iterdir() if p.name.endswith((".tar", ".tar.gz")))
    require(len(subjects) == 8 and all(matches(LEAF, p.name) for p in subjects),
            "official proof did not enumerate the original eight artifact subjects")
    public = doc["destination"]["visibility"] == "public"
    bundles = [attest(doc, subject, output_bundle=public) for subject in subjects]
    if public:
        proof = b"\n".join(sorted(set(bundles))) + b"\n"
        stamp(authorization_dir / PUBLIC_PROOF, proof)
        print(f"Public origin attestation bundle SHA-256 {digest(proof)}")


def public_provenance(doc, directory):
    proof = directory / PUBLIC_PROOF
    require(artifact_hash(proof) == doc["public_provenance_sha256"],
            "verified public provenance companion changed or is outside the signed disclosure")
    return proof


def reopen(doc, decision_run, folder, policy, authority_dir, reviewer):
    repo = doc["origin"]["repository"]
    original_run(doc, api(f"repos/{repo}/actions/runs/{doc['qualification_run']}"), decision_run)
    authorization = retained_authority(doc, authority_dir, reviewer)
    raw = run("go", "run", "./scripts/releaseproof", "-dir", folder, "-policy", policy, "-class", "official",
              "-version", doc["version"], "-upgrade-from", doc["upgrade_from"], "-commit", doc["candidate_commit"],
              "-builder", expected_builder(doc), "-expect-payload", doc["payload_sha256"], "-expect-bundle", doc["bundle_sha256"])
    report = parse(raw)
    subjects = check_bundle(doc, report)
    attest(doc, authorization)
    proof = public_provenance(doc, authority_dir) if doc["destination"]["visibility"] == "public" else None
    for leaf in subjects:
        attest(doc, folder / leaf, local_bundle=proof)
    return report


def checked_tag(doc, credential, may_be_missing):
    target = doc["destination"]
    prefix = f"repos/{target['repository']}"
    path = f"refs/tags/{target['tag']}"
    references = api(f"{prefix}/git/matching-refs/tags/{target['tag']}", credential)
    require(isinstance(references, list), "unreadable reviewed destination tag lookup")
    entries = [row["object"] for row in references if row["ref"] == path]
    if not entries:
        require(may_be_missing, "the public destination must already have the reviewed immutable tag")
        return False
    require(len(entries) == 1, "ambiguous exact reviewed destination tag")
    obj, = entries
    seen = set()
    while obj["type"] == "tag":
        key = obj["sha"]
        require(matches(COMMIT, key) and key not in seen and len(seen) < 8, "unexpected annotated tag chain")
        seen.add(key)
        link = api(f"{prefix}/git/tags/{key}", credential)
        require(link["sha"] == key, "wrong exact remote annotated tag object")
        obj = link["object"]
    require(obj["type"] == "commit" and obj["sha"] == doc["candidate_commit"],
            "destination tag does not resolve to the original immutable candidate C")
    return True


def destination_preflight(doc, credential):
    target = doc["destination"]
    prefix = f"repos/{target['repository']}"
    private = target["visibility"] == "private"
    record = api(prefix, credential)
    require(repository_matches(record, target["repository"], target["repository_id"], private) and
            record.get("visibility") == target["visibility"],
            "destination name, stable repository ID or visibility differs from the signed authority")
    source = api(f"{prefix}/git/commits/{doc['candidate_commit']}", credential)
    require(source["sha"] == doc["candidate_commit"], "original immutable source is absent at the destination")
    return checked_tag(doc, credential, may_be_missing=private)


def checked_assets(doc, report, folder, authority_dir):
    check_bundle(doc, report)
    files = {row["name"]: row["sha256"] for row in report["files"]}
    require(len(files) == len(report["files"]) and set(files) == {path.name for path in folder.iterdir()} and
            all(matches(LEAF, leaf) and matches(DIGEST, expected) and artifact_hash(folder / leaf) == expected
                for leaf, expected in files.items()),
            "previously verified product asset inventory or bytes changed before draft creation")
    output = [folder / name for name in sorted(files)]
    if doc["destination"]["visibility"] == "public":
        require(authority_dir is not None, "public draft must carry the read-only verified origin attestation companion")
        output.append(public_provenance(doc, authority_dir))
    return output


def draft(doc, decision_commit, folder, prepared, expected_sha, authority_dir, visibility):
    require(doc["destination"]["visibility"] == visibility,
            "protected draft route does not match the signed destination")
    raw = read_regular(prepared)
    require(matches(DIGEST, expected_sha) and digest(raw) == expected_sha,
            "previous protected step's exact local readback changed")
    ready = parse(raw)
    require(ready["decision"] == doc and ready["decision_commit"] == decision_commit,
            "the exact prior read-only verification names another reviewed decision")
    files = checked_assets(doc, ready["bundle"], folder, authority_dir)
    public = visibility == "public"
    credential = "RELEASE_DESTINATION_TOKEN" if public else "GH_TOKEN"
    existing = destination_preflight(doc, credential)
    target = doc["destination"]
    name, tag, source = (target["repository"], target["tag"], doc["candidate_commit"])
    notes = f"Official release {doc['version']} from immutable source `{source}`. Verify with `drostctl release verify`.\n\n"
    if public:
        origin = doc["origin"]["repository"]
        notes += (f"Origin build attestations are in `{PUBLIC_PROOF}`. Verify each archive with "
                  f"`gh attestation verify FILE --bundle {PUBLIC_PROOF} --repo {origin} "
                  f"--signer-workflow {origin}/{WORKFLOW} --source-ref refs/heads/main --source-digest {source} --signer-digest {source} "
                  "--deny-self-hosted-runners` and independently obtained GitHub attestation trust.\n")
    else:
        origin = doc["origin"]["repository"]
        notes += (f"[Reviewed release gates](https://github.com/{origin}/blob/{decision_commit}/{GATES}) and "
                  f"[publication decision](https://github.com/{origin}/blob/{decision_commit}/docs/release-decisions/{tag}.json) "
                  "apply to the frozen bytes in this release.\n")
    with tempfile.TemporaryDirectory(prefix="reviewed-draft-") as work:
        note_path = Path(work) / "notes.md"
        stamp(note_path, notes.encode())
        args = ["release", "create", tag, *files, "--repo", name, "--target", source, "--draft",
                "--title", f"Drost Sentry {doc['version']}", "--notes-file", note_path]
        if public or existing:
            args.append("--verify-tag")
        github(*args, credential=credential)
    # A new private draft may defer actual tag creation. The public path must
    # retain the already prepared tag at C. Never move or publish any ref.
    final = decode(github("release", "view", tag, "--repo", name, "--json", "isDraft,tagName,targetCommitish,url",
                          credential=credential))
    require(final["isDraft"] is True and final["tagName"] == tag and final["url"].startswith(f"https://github.com/{name}/releases/"),
            "the resulting draft does not identify the reviewed repository and tag")
    bound = checked_tag(doc, credential, may_be_missing=not (public or existing))
    require(bound or final["targetCommitish"] == source, "the resulting draft no longer targets the immutable candidate")
    return {"repository": name, "tag": tag, "source": source, "draft": final["url"]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("authorize", "capture-provenance", "select", "reopen", "draft"))
    p.add_argument("--expect-authority")
    p.add_argument("--capture-authority", type=Path)
    p.add_argument("--authority-dir", type=Path)
    p.add_argument("--dir", type=Path)
    p.add_argument("--policy", type=Path)
    p.add_argument("--ready", type=Path)
    p.add_argument("--ready-sha256")
    p.add_argument("--visibility", choices=("private", "public"))
    args = p.parse_args()
    candidate, version, upgrades = (os.environ[key] for key in ("CANDIDATE", "VERSION", "UPGRADE_FROM"))
    reference, head = os.environ["GITHUB_REF"], os.environ["GITHUB_SHA"]
    origin = checked_origin(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_REPOSITORY_ID"],
                            os.environ["GITHUB_WORKFLOW_REF"], os.environ["GITHUB_WORKFLOW_SHA"], head, os.environ["GITHUB_SERVER_URL"])
    reviewer = os.environ.get("RELEASE_DECISION_TRUST", "")
    if args.mode == "authorize":
        body = os.environ.get("RELEASE_CANDIDATE_AUTHORITY", "").encode()
        approved = authorize(body, reference, head, candidate, version, upgrades, origin, args.expect_authority)
        signature = base64.b64decode(os.environ.get("RELEASE_CANDIDATE_AUTHORITY_SIG", ""), validate=True)
        verify_signature(body, signature, reviewer)
        if args.capture_authority is not None:
            args.capture_authority.mkdir(mode=0o700)
            stamp(args.capture_authority / "authorization.json", body)
            stamp(args.capture_authority / "authorization.sig", signature)
        print(approved)
        return
    if args.mode == "capture-provenance":
        require(reference == "refs/heads/main" and head == candidate and args.dir is not None and args.authority_dir is not None,
                "capture provenance only for the exact verified candidate checkout and signed build authority")
        capture_provenance(args.dir, args.authority_dir, identity(candidate, version, upgrades), origin, reviewer)
        return
    doc = publication(Path.cwd().resolve(), reference, head, candidate, version, upgrades, reviewer, origin)
    if args.mode == "select":
        print(json.dumps(doc, sort_keys=True))
    elif args.mode == "reopen":
        require(args.dir is not None and args.policy is not None and args.authority_dir is not None,
                "select the exact transferred bundle, source authority and independent publisher trust")
        report = reopen(doc, os.environ["GITHUB_RUN_ID"], args.dir, args.policy, args.authority_dir, reviewer)
        if args.ready is not None:
            stamp(args.ready, canonical({"decision": doc, "decision_commit": head, "bundle": report}))
        print(json.dumps(report, sort_keys=True))
    else:
        require(args.dir is not None and args.ready is not None and args.visibility is not None,
                "draft requires the exact prior read-only step's local proof and a selected protected route")
        print(json.dumps(draft(doc, head, args.dir, args.ready, args.ready_sha256, args.authority_dir, args.visibility), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, binascii.Error, subprocess.SubprocessError) as error:
        print(f"release decision refused: {error}", file=sys.stderr)
        sys.exit(1)
