import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import verify_resources as verifier


class DeployedResourceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        state = Path(temp.name)
        self.proc = state / "proc"
        self.root = state / "cgroups"
        self.slice = "/sentry.slice/sentry-reference.slice"
        self.parent = self.root / "sentry.slice"
        self.budget = self.root / self.slice.lstrip("/")
        boot = self.proc / "sys/kernel/random/boot_id"
        boot.parent.mkdir(parents=True)
        boot.write_text("boot")
        self.budget.mkdir(parents=True)
        (self.root / "cgroup.controllers").touch()
        (self.budget / "cpuset.cpus.effective").write_text("0-3")
        for directory, cpu, memory, swap in [
            (self.parent, "max 100000", "max", "max"),
            (self.budget, "400000 100000", str(verifier.MEMORY), "0"),
        ]:
            for name, value in (("cpu.max", cpu), ("memory.max", memory), ("memory.swap.max", swap)):
                (directory / name).write_text(value)

        self.release_dir = state
        self.postgres_pins = {
            "os": "linux", "arch": "amd64",
            "config_digest": "sha256:" + "a" * 64, "manifest_digest": "sha256:" + "b" * 64,
        }
        self.postgres_local_tag = self.postgres_pins["manifest_digest"]
        dependency = json.dumps({"format": "drost.sentry.dependency-manifest.v1", "components": [
            {"name": "postgresql", "kind": "oci-image", "platforms": [
                self.postgres_pins, {"os": "linux", "arch": "arm64",
                                     "config_digest": "sha256:" + "c" * 64,
                                     "manifest_digest": "sha256:" + "d" * 64},
            ]},
        ]}).encode()
        (self.release_dir / "runtime-dependencies.json").write_bytes(dependency)
        self.manifest = json.dumps({
            "documents": [{"name": "runtime-dependencies", "file": "runtime-dependencies.json",
                           "sha256": verifier.digest(dependency)}],
            "artifacts": [{"name": name, "arch": "amd64", "image": {
                "config_digest": name + "-config", "manifest_digest": name + "-manifest",
            }} for name in ("runtime", "edge")],
        }).encode()
        self.containers = {}
        projects = {"runtime": "sample-runtime", "edge": "sample-edge", "application": "sample-app"}
        runtime = {"name": projects["runtime"], "services": {}}
        edge = {"name": projects["edge"], "services": {}}
        for group, manifest, names in [
            ("runtime", runtime, ("platform", "gateway", "postgres", "catalog-migrate")),
            ("edge", edge, ("frontdoor", "restoration")),
            ("application", None, ("app",)),
        ]:
            for name in names:
                self.container(projects[group], group, manifest, name)

        edge_path = state / "edge" / "compose.cutover.json"
        edge_path.parent.mkdir()
        edge_path.write_text(json.dumps(edge))
        self.plan = {
            "format": "drost.sentry.local-plan.v1", "mode": "compose",
            "reference_profile": "capacity-4c8g-r1", "catalog": {"backend": "postgresql"},
            "installation": "sample", "state_dir": str(state), "compose_manifest": runtime,
            "customer": {"compose_projects": projects, "application": {
                "compose_project": projects["application"], "service": "app",
            }, "release": {
                "version": "evaluation", "arch": "amd64", "manifest_sha256": verifier.digest(self.manifest),
                "runtime_image_config": "runtime-config", "edge_image_config": "edge-config",
            }},
            "artifacts": {"compose-edge-cutover": verifier.digest(edge_path.read_bytes()),
                          "release-manifest": verifier.digest(self.manifest),
                          "dependency-manifest": verifier.digest(dependency)},
        }

    def process(self, pid, group):
        directory = self.proc / str(pid)
        directory.mkdir(exist_ok=True)
        (directory / "stat").write_text(f"{pid} (process name) S" + " 1" * 19)
        (directory / "cgroup").write_text(f"0::{group}\n")

    def container(self, project, group, manifest, name):
        number = len(self.containers) + 1
        cid = f"{number:064x}"
        pid = number + 100
        oneoff = name == "catalog-migrate"
        labels = {}
        image = self.postgres_pins["manifest_digest"] if name == "postgres" else group + "-manifest"
        if group != "application":
            labels.update({verifier.INSTALLATION: "sample", verifier.COMPONENT: name,
                           verifier.RELEASE: "evaluation"})
            spec = {"labels": dict(labels), "image": image, "cgroup_parent": "sentry-reference.slice"}
            spec.update({"profiles": ["migrate"]} if oneoff else {"restart": "unless-stopped"})
            manifest["services"][name] = spec
        labels.update({verifier.PROJECT: project, verifier.SERVICE: name,
                       verifier.ONEOFF: str(oneoff)})
        self.containers[cid] = {
            "Id": cid, "Name": "/" + name, "Image": image, "RestartCount": 0,
            "Config": {"Labels": labels},
            "State": {"Pid": 0 if oneoff else pid, "Running": not oneoff, "Paused": False,
                      "Restarting": False, "Status": "exited" if oneoff else "running",
                      "ExitCode": 0, "StartedAt": "started"},
        }
        if not oneoff:
            parent = "/system.slice" if group == "application" else self.slice
            self.process(pid, f"{parent}/docker-{cid}.scope")

    def run_command(self, *args):
        if args[0] == "systemctl":
            return self.slice
        operation = args[3]
        if operation == "info":
            return json.dumps({"ID": "engine", "CgroupVersion": "2", "CgroupDriver": "systemd"})
        if operation == "ps":
            key, value = args[7].removeprefix("label=").split("=", 1)
            return "\n".join(cid for cid, c in self.containers.items() if c["Config"]["Labels"].get(key) == value)
        if operation == "inspect":
            return json.dumps([self.containers[cid] for cid in args[6:]])
        if operation == "top":
            return f"PID\n{self.containers[args[4]]['State']['Pid']}"
        if operation == "image":
            return self.postgres_local_tag
        self.fail(f"unexpected command {args}")

    def verify(self, **excluded):
        report = {}
        verifier.verify(report, self.plan, self.manifest, self.release_dir, excluded, self.run_command, self.proc, self.root)
        return report

    def test_reference_installation_and_external_processes(self):
        self.process(201, "/user.slice")
        self.process(202, "/user.slice")
        report = self.verify(generator=201, observer=202)
        self.assertEqual(len(report["services"]), 5)
        self.assertEqual(set(report["excluded"]), {"fixture", "generator", "observer"})
        self.assertEqual(len(report["one_shot_jobs"]), 1)

    def test_postgres_accepts_both_signed_image_ids(self):
        postgres = next(c for c in self.containers.values() if c["Name"] == "/postgres")
        self.postgres_local_tag = "sha256:" + "0" * 64
        for store, field in (("classic", "config_digest"), ("containerd", "manifest_digest")):
            with self.subTest(store=store):
                postgres["Image"] = self.postgres_pins[field]
                self.assertEqual(self.verify()["services"]["sample-runtime/postgres"]["image"],
                                 self.postgres_pins[field])

    def test_postgres_rejects_unexpected_image_even_when_tag_agrees(self):
        postgres = next(c for c in self.containers.values() if c["Name"] == "/postgres")
        postgres["Image"] = self.postgres_local_tag = "sha256:" + "0" * 64
        with self.assertRaisesRegex(ValueError, "unexpected image ID.*postgres"):
            self.verify()

    def test_postgres_from_other_architecture_is_rejected(self):
        postgres = next(c for c in self.containers.values() if c["Name"] == "/postgres")
        postgres["Image"] = self.postgres_local_tag = "sha256:" + "d" * 64
        with self.assertRaisesRegex(ValueError, "unexpected image ID.*postgres"):
            self.verify()

    def test_postgres_dependency_must_match_signed_release_and_plan(self):
        path = self.release_dir / "runtime-dependencies.json"
        path.write_bytes(path.read_bytes() + b" ")
        self.plan["artifacts"]["dependency-manifest"] = verifier.digest(path.read_bytes())
        with self.assertRaisesRegex(ValueError, "differs from the signed release or reviewed plan"):
            self.verify()

    def test_empty_enumeration(self):
        self.containers.clear()
        with self.assertRaisesRegex(ValueError, "empty or invalid"):
            self.verify()

    def test_command_failure(self):
        def fail(*args):
            raise subprocess.CalledProcessError(1, args)

        self.run_command = fail
        with self.assertRaises(subprocess.CalledProcessError):
            self.verify()

    def test_missing_role(self):
        cid = next(cid for cid, c in self.containers.items() if c["Name"] == "/gateway")
        del self.containers[cid]
        with self.assertRaisesRegex(ValueError, "missing roles.*gateway"):
            self.verify()

    def test_running_role_in_wrong_slice(self):
        cid = next(cid for cid, c in self.containers.items() if c["Name"] == "/platform")
        self.process(self.containers[cid]["State"]["Pid"], f"/system.slice/docker-{cid}.scope")
        with self.assertRaisesRegex(ValueError, "misplaced /platform"):
            self.verify()

    def test_fixture_in_budget(self):
        cid = next(cid for cid, c in self.containers.items() if c["Name"] == "/app")
        self.process(self.containers[cid]["State"]["Pid"], f"{self.slice}/docker-{cid}.scope")
        with self.assertRaisesRegex(ValueError, "misplaced /app"):
            self.verify()

    def test_observer_in_budget(self):
        self.process(201, self.slice + "/observer.scope")
        with self.assertRaisesRegex(ValueError, "misplaced observer"):
            self.verify(observer=201)

    def test_wrong_limits(self):
        for name, expected, bad in (("cpu.max", "400000 100000", "600000 100000"),
                                    ("memory.max", str(verifier.MEMORY), "max"),
                                    ("memory.swap.max", "0", "max")):
            with self.subTest(name=name):
                file = self.budget / name
                file.write_text(bad)
                with self.assertRaisesRegex(ValueError, "wrong limits"):
                    self.verify()
                file.write_text(expected)

    def test_ancestor_limit(self):
        (self.parent / "cpu.max").write_text("100000 100000")
        with self.assertRaisesRegex(ValueError, "reduces the effective budget"):
            self.verify()

    def test_wrong_installation_label(self):
        gateway = next(c for c in self.containers.values() if c["Name"] == "/gateway")
        gateway["Config"]["Labels"][verifier.INSTALLATION] = "other"
        with self.assertRaisesRegex(ValueError, "wrong installation identity"):
            self.verify()

    def test_running_migration_job(self):
        job = next(c for c in self.containers.values() if c["Name"] == "/catalog-migrate")
        job["State"].update({"Running": True, "Status": "running", "Pid": 200})
        with self.assertRaisesRegex(ValueError, "migration job still running"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
