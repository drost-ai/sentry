import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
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


def valid(c):
    return {"format": R.DECISION, "candidate_commit": c, "version": VERSION, "upgrade_from": UPGRADES,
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
        payload = {"format": R.REQUEST, "candidate_commit": cs, "version": VERSION, "upgrade_from": UPGRADES}
        raw = json.dumps(payload)
        opts = ("refs/heads/main", cs, cs, VERSION, UPGRADES)
        seen = R.authorize(raw, *opts)
        self.assertEqual(seen, R.authorize(raw, *opts, expected=seen))
        with self.assertRaisesRegex(ValueError, "differs from the reviewed qualification"):
            R.authorize(raw, *opts, expected="f" * 64)
        with self.assertRaisesRegex(ValueError, "independent release authority"):
            R.authorize(raw, "refs/heads/main", cs, cs, VERSION, "0.0.2,0.0.1")
        with self.assertRaisesRegex(ValueError, "frozen main commit"):
            R.authorize(raw, "refs/heads/main", "b" * 40, cs, VERSION, UPGRADES)
        duplicate = raw[:-1] + ', "candidate_commit": "' + cs + '"}'
        with self.assertRaisesRegex(ValueError, "duplicate"):
            R.authorize(duplicate, *opts)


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
            return R.publication(self.repo, "refs/heads/main", d or self.d, c or self.c, VERSION, upgrades, "fixture")

    def test_d_can_review_only_evidence_while_c_remains_exact(self):
        self.assertEqual(self.select(), self.doc)
        self.assertEqual(cmd(self.repo, "show", f"{self.c}:{R.GATES}"), "frozen snapshot with open gates")
        with self.assertRaisesRegex(ValueError, "another candidate, version or upgrade list"):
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
                "path": R.WORKFLOW, "repository": {"full_name": REPO, "private": True}, "head_repository": {"full_name": REPO, "private": True},
                "status": "completed", "conclusion": "success"}

    def test_failed_run_wrong_attempt_other_repo_and_same_run_rejected(self):
        record = self.run_record()
        R.original_run(self.doc, record, REPO, "3420")
        for changes in ({"conclusion": "failure"}, {"run_attempt": 1}, {"head_sha": self.d},
                        {"head_repository": {"full_name": "fixture/other"}}, {"repository": {"full_name": REPO, "private": False}}, {"path": ".github/workflows/other.yml"}):
            with self.assertRaisesRegex(ValueError, "original protected candidate run"):
                R.original_run(self.doc, record | changes, REPO, "3420")
        with self.assertRaisesRegex(ValueError, "original protected candidate run"):
            R.original_run(self.doc, record, REPO, "3404")

    def make_report(self):
        return {**{k: self.doc[k] for k in ("version", "manifest_sha256", "payload_sha256", "bundle_sha256")},
                "class": "official", "builder": R.expected_builder(self.doc, REPO), "source_commit": self.c,
                "files": [{"name": f"subject-{i}.tar"} for i in range(8)]}

    def test_exact_official_bundle_and_all_eight_attestations(self):
        report = self.make_report()
        proof = (json.dumps(self.run_record()).encode(), json.dumps(report).encode(), *[b"verified"] * 8)
        with patch.object(R, "run", side_effect=proof) as used:
            self.assertEqual(R.reopen(self.doc, REPO, "3430", Path("/exact-transfer"), Path("/independent-policy")), report)
            self.assertEqual(used.call_count, 10)
            go = used.call_args_list[1].args
            self.assertIn(self.c, go)
            self.assertIn(self.doc["bundle_sha256"], go)
            self.assertIn(self.doc["payload_sha256"], go)
            for line in used.call_args_list[2:]:
                self.assertEqual(line.args[:3], ("gh", "attestation", "verify"))
                self.assertIn(self.c, line.args)
                self.assertIn("--deny-self-hosted-runners", line.args)
        for patch_fields in ({"class": "local-test"}, {"source_commit": self.d}, {"manifest_sha256": "0" * 64},
                             {"bundle_sha256": "0" * 64}, {"payload_sha256": "0" * 64}, {"builder": "wrong hosted run"}):
            with self.assertRaisesRegex(ValueError, "reopened signed candidate"):
                R.check_bundle(self.doc, report | patch_fields, REPO)
        bad = copy.deepcopy(report)
        bad["files"][0]["name"] = "../external.tar"
        with self.assertRaisesRegex(ValueError, "artifact subjects"):
            R.check_bundle(self.doc, bad, REPO)


if __name__ == "__main__":
    unittest.main()
