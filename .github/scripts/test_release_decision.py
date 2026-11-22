import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("release_decision", Path(__file__).with_name("release-decision.py"))
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)

VERSION = "0.1.0-test-fixture"
UPGRADES = "0.0.1,0.0.2"
REPO = "fixture/repository"
ORIGIN = {"repository": REPO, "repository_id": "8101", "workflow": R.WORKFLOW}
PRIVATE = {"repository": REPO, "repository_id": "8101", "visibility": "private", "tag": f"v{VERSION}"}
PUBLIC = {"repository": "destination/sentry", "repository_id": "9202", "visibility": "public", "tag": f"v{VERSION}"}
PROOF = b'{"dsseEnvelope": {}, "mediaType": "fixture", "verificationMaterial": {}}\n'


def authority(c, dest=PRIVATE):
    return {"format": R.REQUEST, **R.identity(c, VERSION, UPGRADES), "origin": ORIGIN, "destination": dest}


def repo_record(target, private):
    return {"full_name": target["repository"], "id": int(target["repository_id"]), "private": private,
            "visibility": "private" if private else "public"}



def cmd(repo, *args):
    return subprocess.run(("git", *args), cwd=repo, check=True, text=True, capture_output=True).stdout.strip()


def init(repo):
    cmd(repo, "init", "--quiet", "-b", "main")
    cmd(repo, "config", "user.name", "Offline fixture")
    cmd(repo, "config", "user.email", "fixture@example.invalid")
    (repo / "docs").mkdir()
    (repo / R.GATES).write_text("frozen snapshot with open gates\n")
    (repo / "payload.txt").write_text("unmodified issued bytes\n")
    return commit(repo, "candidate C")


def commit(repo, message):
    cmd(repo, "add", "--all")
    cmd(repo, "commit", "--quiet", "--no-verify", "-m", message)
    return cmd(repo, "rev-parse", "HEAD")


def valid(c, dest=PRIVATE):
    return {"format": R.DECISION, **R.identity(c, VERSION, UPGRADES), "origin": ORIGIN, "destination": dest,
            "authority_sha256": R.digest(R.canonical(authority(c, dest))),
            **({"public_provenance_sha256": R.digest(PROOF)} if dest == PUBLIC else {}),
            "qualification_run": "3404", "qualification_attempt": "2", "payload_sha256": "1" * 64,
            "bundle_sha256": "2" * 64, "manifest_sha256": "3" * 64,
            "gate_table_sha256": hashlib.sha256(b"separately reviewed evidence table\n").hexdigest()}


def decision(repo, data):
    target = R.decision_path(repo, VERSION)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data))
    target.with_suffix(".sig").write_bytes(bytes(64))
    (repo / R.GATES).write_text("separately reviewed evidence table\n")
    return commit(repo, "publication decision D")


class BeforeBuild(unittest.TestCase):
    def test_authority_binds_known_commit_version_and_upgrade_order(self):
        cs = "a" * 40
        raw = R.canonical(authority(cs))
        opts = ("refs/heads/main", cs, cs, VERSION, UPGRADES, ORIGIN)
        seen = R.authorize(raw, *opts)
        self.assertEqual(seen, R.authorize(raw, *opts, expected=seen))
        with self.assertRaisesRegex(ValueError, "differs from the reviewed qualification"):
            R.authorize(raw, *opts, expected="f" * 64)
        with self.assertRaisesRegex(ValueError, "independent release authority"):
            R.authorize(raw, "refs/heads/main", cs, cs, VERSION, "0.0.2,0.0.1", ORIGIN)
        with self.assertRaisesRegex(ValueError, "frozen main commit"):
            R.authorize(raw, "refs/heads/main", "b" * 40, cs, VERSION, UPGRADES, ORIGIN)
        duplicate = raw[:-1] + f', "candidate_commit": "{cs}"}}'.encode()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            R.authorize(duplicate, *opts)

    def test_workflow_and_signed_destination_bind_both_stable_identities(self):
        c = "a" * 40
        opts = (REPO, "8101", f"{REPO}/{R.WORKFLOW}@refs/heads/main", c, c, "https://github.com")
        self.assertEqual(R.checked_origin(*opts), ORIGIN)
        for i, value in enumerate(("wrong/origin", "", "elsewhere", "b" * 40, "2" * 40, "https://wrong.invalid")):
            with self.subTest(field=i), self.assertRaisesRegex(ValueError, "custody workflow"):
                R.checked_origin(*(opts[:i] + (value,) + opts[i+1:]))
        raw = R.canonical(authority(c, PUBLIC))
        self.assertEqual(R.authorize(raw, "refs/heads/main", c, c, VERSION, UPGRADES, ORIGIN), R.digest(raw))
        for dest in (PUBLIC | {"tag": "v9.9.9"}, PUBLIC | {"repository_id": "8101"},
                     PUBLIC | {"visibility": "private"}, PRIVATE | {"repository": REPO.upper(), "visibility": "public"}):
            with self.subTest(destination=dest), self.assertRaises(ValueError):
                R.request(R.canonical(authority(c, dest)), R.identity(c, VERSION, UPGRADES), ORIGIN)
        unsigned = authority(c) | {"origin": ORIGIN | {"repository_id": "9999"}}
        with self.assertRaisesRegex(ValueError, "independent release authority"):
            R.request(R.canonical(unsigned), R.identity(c, VERSION, UPGRADES), ORIGIN)


class ExactSignature(unittest.TestCase):
    def test_existing_public_rfc8032_verification_vector(self):
        # Published nonsecret verification vector, with no private key or signing.
        key = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        der = bytes.fromhex("302a300506032b6570032100" + key)
        public = "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode() + "\n-----END PUBLIC KEY-----\n"
        signature = bytes.fromhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                                  "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
        R.verify_signature(b"\x72", signature, public)
        with self.assertRaises(subprocess.CalledProcessError):
            R.verify_signature(b"\x70", signature, public)
        with self.assertRaisesRegex(ValueError, "detached Ed25519"):
            R.verify_signature(b"\x72", b"", public)


class AfterBuild(unittest.TestCase):
    def setUp(self):
        path = self.enterContext(tempfile.TemporaryDirectory())
        self.repo = Path(path).resolve()
        self.c = init(self.repo)
        self.doc = valid(self.c)
        self.d = decision(self.repo, self.doc)

    def select(self, d=None, c=None, upgrades=UPGRADES):
        with patch.object(R, "verify_signature"):
            return R.publication(self.repo, "refs/heads/main", d or self.d, c or self.c, VERSION, upgrades, "fixture", ORIGIN)

    def test_d_can_review_only_evidence_while_c_remains_exact(self):
        self.assertEqual(self.select(), self.doc)
        self.assertEqual(cmd(self.repo, "show", f"{self.c}:{R.GATES}"), "frozen snapshot with open gates")
        with self.assertRaisesRegex(ValueError, "another origin, candidate, version or upgrade list"):
            self.select(upgrades="")
        with self.assertRaisesRegex(ValueError, "separate reviewed decision"):
            self.select(c=self.d)

    def test_changed_gate_evidence_rejected_even_for_same_candidate(self):
        (self.repo / R.GATES).write_text("different gate evidence under the same claimed decision\n")
        d = commit(self.repo, "changed evidence")
        with self.assertRaisesRegex(ValueError, "authenticate the exact reviewed gate table"):
            self.select(d=d)

    def test_changed_payload_or_untracked_work_rejected(self):
        (self.repo / "junk.txt").write_text("untracked")
        with self.assertRaisesRegex(ValueError, "checkout is not clean"):
            self.select()
        (self.repo / "junk.txt").unlink()
        (self.repo / "payload.txt").write_text("changed")
        d = commit(self.repo, "changed output would require new qualification")
        with self.assertRaisesRegex(ValueError, "may change only"):
            self.select(d=d)

    def test_no_candidate_use_of_preexisting_decision(self):
        cmd(self.repo, "checkout", "--detach", self.c)
        leaf = R.decision_path(self.repo, VERSION)
        leaf.parent.mkdir(parents=True)
        leaf.write_text("{}")
        before = commit(self.repo, "decision already present at freeze")
        after = decision(self.repo, valid(before))
        with self.assertRaisesRegex(ValueError, "must be new"):
            self.select(d=after, c=before)

    def run_record(self):
        return {"id": 3404, "run_attempt": 2, "head_sha": self.c, "head_branch": "main", "event": "workflow_dispatch",
                "path": R.WORKFLOW, "repository": repo_record(ORIGIN, True), "head_repository": repo_record(ORIGIN, True),
                "status": "completed", "conclusion": "success"}

    def test_failed_run_wrong_attempt_other_repo_and_same_run_rejected(self):
        record = self.run_record()
        R.original_run(self.doc, record, "3420")
        for changes in ({"conclusion": "failure"}, {"run_attempt": 1}, {"head_sha": self.d},
                        {"head_repository": {"full_name": "fixture/other"}}, {"repository": repo_record(ORIGIN, False)},
                        {"repository": repo_record(ORIGIN, True) | {"id": 45}}, {"path": ".github/workflows/other.yml"}):
            with self.assertRaisesRegex(ValueError, "original protected candidate run"):
                R.original_run(self.doc, record | changes, "3420")
        with self.assertRaisesRegex(ValueError, "original protected candidate run"):
            R.original_run(self.doc, record, "3404")

    def make_report(self):
        return {**{k: self.doc[k] for k in ("version", "manifest_sha256", "payload_sha256", "bundle_sha256")},
                "class": "official", "builder": R.expected_builder(self.doc), "source_commit": self.c,
                "files": [{"name": f"subject-{i}.tar"} for i in range(8)]}

    def test_exact_official_bundle_and_all_original_attestations(self):
        report = self.make_report()
        authorization = Path("/retained-authority/authorization.json")
        with (patch.object(R, "api", return_value=self.run_record()) as api,
              patch.object(R, "retained_authority", return_value=authorization),
              patch.object(R, "run", return_value=R.canonical(report)) as go,
              patch.object(R, "github") as used):
            self.assertEqual(R.reopen(self.doc, "3430", Path("/exact-transfer"), Path("/policy"), authorization.parent,
                                      "reviewer"), report)
            self.assertEqual(used.call_count, 9)
            self.assertEqual(used.call_args_list[0].args[2], authorization)
            self.assertIn(self.c, go.call_args.args)
            self.assertIn(self.doc["bundle_sha256"], go.call_args.args)
            self.assertIn(self.doc["payload_sha256"], go.call_args.args)
            api.assert_called_once_with(f"repos/{REPO}/actions/runs/3404")
            for line in used.call_args_list:
                self.assertEqual(line.args[:2], ("attestation", "verify"))
                self.assertIn(self.c, line.args)
                self.assertIn("--deny-self-hosted-runners", line.args)
        for patch_fields in ({"class": "local-test"}, {"source_commit": self.d}, {"manifest_sha256": "0" * 64},
                             {"bundle_sha256": "0" * 64}, {"payload_sha256": "0" * 64}, {"builder": "wrong hosted run"}):
            with self.assertRaisesRegex(ValueError, "reopened signed candidate"):
                R.check_bundle(self.doc, report | patch_fields)
        bad = copy.deepcopy(report)
        bad["files"][0]["name"] = "../external.tar"
        with self.assertRaisesRegex(ValueError, "artifact subjects"):
            R.check_bundle(self.doc, bad)


    def test_retained_signed_request_cannot_be_retargeted_by_d(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        authorization = root / "authorization.json"
        authorization.write_bytes(R.canonical(authority(self.c)))
        authorization.with_suffix(".sig").write_bytes(bytes(64))
        with patch.object(R, "verify_signature") as verified:
            self.assertEqual(R.retained_authority(self.doc, root, "reviewer"), authorization)
            verified.assert_called_once_with(authorization.read_bytes(), bytes(64), "reviewer")
            with self.assertRaisesRegex(ValueError, "destination differs"):
                R.retained_authority(self.doc | {"destination": PUBLIC}, root, "reviewer")
            with self.assertRaisesRegex(ValueError, "original build authorization"):
                R.retained_authority(self.doc | {"authority_sha256": "f" * 64}, root, "reviewer")


    def test_public_provenance_is_captured_privately_and_verified_from_its_signed_bytes(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        auth, payload = work / "authority", work / "payload"
        auth.mkdir()
        payload.mkdir()
        approved = auth / "authorization.json"
        approved.write_bytes(R.canonical(authority(self.c, PUBLIC)))
        approved.with_suffix(".sig").write_bytes(bytes(64))
        report = self.make_report()
        for subject in report["files"]:
            (payload / subject["name"]).write_text("fixture")
        bundle = {"mediaType": "fixture", "verificationMaterial": {}, "dsseEnvelope": {}}
        rows = R.canonical([{"attestation": {"bundle": bundle}, "ignored_other_output": "fixture private metadata"}])
        with (patch.object(R, "verify_signature"), patch.object(R, "github", return_value=rows) as gh,
              patch("builtins.print")):
            R.capture_provenance(payload, auth, R.identity(self.c, VERSION, UPGRADES), ORIGIN, "reviewer")
        self.assertEqual(gh.call_count, 9)
        self.assertNotIn("--format", gh.call_args_list[0].args)
        self.assertEqual((auth / R.PUBLIC_PROOF).read_bytes(), R.canonical(bundle) + b"\n")
        doc = valid(self.c, PUBLIC) | {"public_provenance_sha256": R.digest(R.canonical(bundle) + b"\n")}
        with (patch.object(R, "verify_signature"), patch.object(R, "api", return_value=self.run_record()),
              patch.object(R, "run", return_value=R.canonical(report)), patch.object(R, "github") as used):
            self.assertEqual(R.reopen(doc, "3430", payload, work / "policy", auth, "reviewer"), report)
            self.assertEqual(used.call_args_list[0].args[2], approved)
            self.assertNotIn("--bundle", used.call_args_list[0].args)
            for subject in used.call_args_list[1:]:
                self.assertEqual(subject.args[-2:], ("--bundle", auth / R.PUBLIC_PROOF))
            with self.assertRaisesRegex(ValueError, "outside the signed disclosure"):
                R.reopen(doc | {"public_provenance_sha256": "5" * 64}, "3430", payload, work / "policy", auth, "reviewer")

    def test_public_provenance_rejects_unknown_hosted_result_shape(self):
        with patch.object(R, "github", return_value=R.canonical([{"attestation": {"bundle": "not a bundle"}}])):
            with self.assertRaisesRegex(ValueError, "unexpected verified attestation bundle"):
                R.attest(self.doc, Path("/release.tar"), output_bundle=True)


class GatedDestination(unittest.TestCase):
    def setup_assets(self, target):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.c, self.d = "a" * 40, "d" * 40
        self.doc = valid(self.c, target)
        self.files, self.proof, self.ready = work / "files", None, work / "ready"
        self.files.mkdir()
        names = [f"artifact-{i}.tar.gz" for i in range(8)] + ["manifest.json", "LICENSING.md"]
        report = {**{k: self.doc[k] for k in ("manifest_sha256", "bundle_sha256", "payload_sha256", "version")},
                  "class": "official", "builder": R.expected_builder(self.doc), "source_commit": self.c, "files": []}
        for name in names:
            (self.files / name).write_text(name)
            report["files"].append({"name": name, "sha256": R.digest(name.encode())})
        if target == PUBLIC:
            self.proof = work / "provenance"
            self.proof.mkdir()
            (self.proof / R.PUBLIC_PROOF).write_bytes(PROOF)
        self.ready.write_bytes(R.canonical({"decision": self.doc, "decision_commit": self.d, "bundle": report}))
        self.expected = R.digest(self.ready.read_bytes())
        self.tag = target["tag"]
        self.repo = target["repository"]
        self.public = target == PUBLIC
        self.answer = {"isDraft": True, "tagName": self.tag, "targetCommitish": self.c,
                       "url": f"https://github.com/{self.repo}/releases/tag/{self.tag}"}
        self.annotated_tag = "e" * 40

    def api(self, path, credential):
        self.assertEqual(credential, "RELEASE_DESTINATION_TOKEN" if self.public else "GH_TOKEN")
        prefix = f"repos/{self.repo}"
        if path == prefix:
            return repo_record(self.doc["destination"], not self.public)
        if path == f"{prefix}/git/commits/{self.c}":
            return {"sha": self.c}
        if path == f"{prefix}/git/matching-refs/tags/{self.tag}":
            if not self.public:
                return []
            return [{"ref": f"refs/tags/{self.tag}", "object": {"type": "tag", "sha": self.annotated_tag}}]
        if path == f"{prefix}/git/tags/{self.annotated_tag}":
            return {"sha": self.annotated_tag, "object": {"type": "commit", "sha": self.c}}
        self.fail(f"unexpected GitHub read {path}")

    def draft(self, **changes):
        opts = dict(doc=self.doc, decision_commit=self.d, folder=self.files, prepared=self.ready,
                    expected_sha=self.expected, authority_dir=self.proof, visibility="public" if self.public else "private")
        return R.draft(**(opts | changes))

    def process(self, *args, credential):
        self.assertEqual(credential, "RELEASE_DESTINATION_TOKEN" if self.public else "GH_TOKEN")
        if args[0:2] == ("release", "view"):
            return R.canonical(self.answer)
        self.assertEqual(args[0:3], ("release", "create", self.tag))
        self.assertIn("--draft", args)
        self.assertEqual(args[args.index("--repo") + 1], self.repo)
        self.assertEqual(args[args.index("--target") + 1], self.c)
        self.assertEqual("--verify-tag" in args, self.public)
        expected_files = set(self.files.iterdir())
        if self.public:
            expected_files.add(self.proof / R.PUBLIC_PROOF)
        self.assertEqual(set(args[3:args.index("--repo")]), expected_files)
        return b"created fixture draft"

    def test_existing_private_route_to_original_exact_c_with_missing_tag(self):
        self.setup_assets(PRIVATE)
        with patch.object(R, "api", side_effect=self.api), patch.object(R, "github", side_effect=self.process) as gh:
            self.assertEqual(self.draft()["source"], self.c)
            self.assertEqual(gh.call_count, 2)

    def test_explicit_public_route_uses_approved_destination_proof_and_annotated_tag(self):
        self.setup_assets(PUBLIC)
        with patch.object(R, "api", side_effect=self.api), patch.object(R, "github", side_effect=self.process) as gh:
            self.assertEqual(self.draft()["repository"], PUBLIC["repository"])
            self.assertEqual(gh.call_count, 2)

    def test_wrong_remote_identity_visibility_c_or_tag_prevents_any_draft_write(self):
        self.setup_assets(PUBLIC)
        cases = ((f"repos/{self.repo}", repo_record(PUBLIC, False) | {"id": 4}, "destination name"),
                 (f"repos/{self.repo}", repo_record(PUBLIC, True), "destination name"),
                 (f"repos/{self.repo}", repo_record(PUBLIC, False) | {"visibility": "internal"}, "destination name"),
                 (f"repos/{self.repo}", repo_record(PUBLIC, False) | {"full_name": REPO}, "destination name"),
                 (f"repos/{self.repo}/git/commits/{self.c}", {"sha": self.d}, "source is absent"),
                 (f"repos/{self.repo}/git/matching-refs/tags/{self.tag}", [], "already have"),
                 (f"repos/{self.repo}/git/tags/{self.annotated_tag}",
                  {"sha": self.annotated_tag, "object": {"type": "commit", "sha": self.d}}, "does not resolve"))
        for path, record, error in cases:
            def api(target, credential):
                return record if target == path else self.api(target, credential)
            with (self.subTest(error=error, path=path), patch.object(R, "api", side_effect=api),
                  patch.object(R, "github") as gh, self.assertRaisesRegex(ValueError, error)):
                self.draft()
            gh.assert_not_called()

    def test_changed_assets_approval_proof_or_route_refuses_before_any_destination_call(self):
        self.setup_assets(PUBLIC)
        with patch.object(R, "api") as api, patch.object(R, "github") as gh:
            with self.assertRaisesRegex(ValueError, "route does not match"):
                self.draft(visibility="private")
            with self.assertRaisesRegex(ValueError, "local readback changed"):
                self.draft(expected_sha="0" * 64)
            with self.assertRaisesRegex(ValueError, "another reviewed decision"):
                self.draft(doc=self.doc | {"destination": PUBLIC | {"repository": "other/public"}})
            (self.proof / R.PUBLIC_PROOF).write_text("unreviewed disclosure")
            with self.assertRaisesRegex(ValueError, "provenance companion changed"):
                self.draft()
            (self.files / "artifact-0.tar.gz").write_text("drift")
            with self.assertRaisesRegex(ValueError, "asset inventory or bytes changed"):
                self.draft()
        api.assert_not_called()
        gh.assert_not_called()

    def test_each_github_call_gets_only_the_selected_credential(self):
        with patch.dict(os.environ, {key: key for key in R.TOKENS}), patch.object(R.subprocess, "run") as invoke:
            for credential in ("GH_TOKEN", "RELEASE_DESTINATION_TOKEN"):
                R.github("release", "view", "fixture", credential=credential)
                used = invoke.call_args.kwargs["env"]
                self.assertEqual({key: used[key] for key in R.TOKENS if key in used}, {"GH_TOKEN": credential})
                self.assertEqual(used["GH_HOST"], "github.com")
            R.run("git", "status")
            self.assertTrue(R.TOKENS.isdisjoint(invoke.call_args.kwargs["env"]))
        with patch.dict(os.environ, {"GH_TOKEN": "fixture"}, clear=True):
            with self.assertRaisesRegex(ValueError, "missing scoped GitHub credential"):
                R.github("release", "view", "fixture", credential="RELEASE_DESTINATION_TOKEN")


if __name__ == "__main__":
    unittest.main()
