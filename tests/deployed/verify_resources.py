#!/usr/bin/env python3
"""Verify the deployed capacity-4c8g-r1 budget from the Docker host."""

import argparse
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

INSTALLATION = "ai.drost.sentry.installation"
COMPONENT = "ai.drost.sentry.component"
RELEASE = "ai.drost.sentry.release"
PROJECT = "com.docker.compose.project"
SERVICE = "com.docker.compose.service"
ONEOFF = "com.docker.compose.oneoff"
MEMORY = 8 * 1024**3
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def command(*args):
    return subprocess.run(
        args, capture_output=True, text=True, check=True, timeout=30
    ).stdout.strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def reviewed_postgres(plan, manifest, release_dir):
    documents = [d for d in manifest["documents"] if d["name"] == "runtime-dependencies"]
    require(len(documents) == 1, "expected one signed runtime-dependencies document")
    doc = documents[0]
    filename = doc["file"]
    require(filename not in {"", ".", ".."} and Path(filename).name == filename,
            "invalid runtime dependency document filename")
    data = (release_dir / filename).read_bytes()
    require(digest(data) == doc["sha256"] == plan["artifacts"]["dependency-manifest"],
            "runtime dependency document differs from the signed release or reviewed plan")
    dependencies = json.loads(data)
    require(dependencies["format"] == "drost.sentry.dependency-manifest.v1",
            "unexpected runtime dependency document format")
    components = [c for c in dependencies["components"] if c["name"] == "postgresql"]
    require(len(components) == 1 and components[0]["kind"] == "oci-image",
            "expected one pinned PostgreSQL OCI dependency")
    arch = plan["customer"]["release"]["arch"]
    platforms = [p for p in components[0]["platforms"] if p["os"] == "linux" and p["arch"] == arch]
    require(len(platforms) == 1, f"expected one PostgreSQL image pin for linux/{arch}")
    pins = platforms[0]
    require(all(re.fullmatch(r"sha256:[0-9a-f]{64}", pins[field])
                for field in ("config_digest", "manifest_digest")),
            f"invalid PostgreSQL image digests for linux/{arch}")
    return pins


def reviewed_services(plan, release_bytes, release_dir):
    require(plan["format"] == "drost.sentry.local-plan.v1"
            and plan["mode"] == "compose"
            and plan["reference_profile"] == "capacity-4c8g-r1"
            and plan["catalog"]["backend"] == "postgresql",
            "expected a reviewed capacity-4c8g-r1 customer Compose plan")
    customer = plan["customer"]
    projects = customer["compose_projects"]
    app = customer["application"]
    require(len(set(projects.values())) == 3 and app["compose_project"] == projects["application"],
            "invalid installation project identities")

    edge_bytes = (Path(plan["state_dir"]) / "edge" / "compose.cutover.json").read_bytes()
    require(digest(edge_bytes) == plan["artifacts"]["compose-edge-cutover"],
            "cutover manifest differs from the reviewed plan")

    running = {}
    jobs = {}
    slices = set()
    release = customer["release"]
    require(digest(release_bytes) == release["manifest_sha256"] == plan["artifacts"]["release-manifest"],
            "release manifest differs from the reviewed plan")
    manifest = json.loads(release_bytes)
    images = {artifact["name"]: artifact["image"] for artifact in manifest["artifacts"]
              if artifact["arch"] == release["arch"] and artifact["name"] in {"runtime", "edge"}}
    for role, image in images.items():
        require(image["config_digest"] == release[role + "_image_config"], f"wrong reviewed {role} image")
    postgres = reviewed_postgres(plan, manifest, release_dir)
    for group, compose in (("runtime", plan["compose_manifest"]), ("edge", json.loads(edge_bytes))):
        require(compose["name"] == projects[group], f"wrong {group} project in manifest")
        for name, spec in compose["services"].items():
            labels = spec["labels"]
            require(labels.get(INSTALLATION) == plan["installation"]
                    and labels.get(COMPONENT) == name
                    and labels.get(RELEASE) == release["version"],
                    f"wrong reviewed identity for {group}/{name}")
            slices.add(spec["cgroup_parent"])
            key = (projects[group], name)
            if spec.get("profiles") == ["migrate"] and name in {"catalog-preflight", "catalog-migrate"}:
                jobs[key] = spec
            else:
                require(not spec.get("profiles") and spec.get("restart") == "unless-stopped",
                        f"unexpected service lifecycle for {group}/{name}")
                image = postgres if name == "postgres" else images[group]
                running[key] = (spec, {image["config_digest"], image["manifest_digest"]})
    required = {(projects["runtime"], role) for role in ("platform", "gateway", "postgres")}
    required.update((projects["edge"], role) for role in ("frontdoor", "restoration"))
    require(set(running) == required, "reviewed plan lacks the required reference topology")
    require(len(slices) == 1, "reviewed services do not share one slice")
    slice_name = slices.pop()
    require(re.fullmatch(r"[a-zA-Z0-9_-]+\.slice", slice_name), "invalid slice name")
    return running, jobs, (projects["application"], app["service"]), slice_name


def cgroup_path(value):
    path = PurePosixPath(value)
    require(value.startswith("/") and value == str(path) and ".." not in path.parts,
            f"invalid cgroup path {value!r}")
    return path


def limits(slice_path, root):
    samples = {}
    for group in (slice_path, *slice_path.parents):
        if group == PurePosixPath("/"):
            continue
        directory = root.joinpath(*group.parts[1:])
        quota, period = (directory / "cpu.max").read_text().split()
        period = int(period)
        require(period > 0, f"invalid CPU period at {group}")
        cpu = None if quota == "max" else Fraction(int(quota), period)
        memory = (directory / "memory.max").read_text().strip()
        swap = (directory / "memory.swap.max").read_text().strip()
        samples[str(group)] = {"cpu_max": f"{quota} {period}", "memory_max": memory, "memory_swap_max": swap}
        if group == slice_path:
            require(cpu == 4 and memory == str(MEMORY) and swap == "0",
                    f"wrong limits at {group}: {samples[str(group)]}")
        else:
            require((cpu is None or cpu >= 4) and (memory == "max" or int(memory) >= MEMORY),
                    f"ancestor {group} reduces the effective budget")
    cpus = (root.joinpath(*slice_path.parts[1:]) / "cpuset.cpus.effective").read_text().strip()
    ranges = [tuple(map(int, part.split("-"))) for part in cpus.split(",")]
    require(sum(part[-1] - part[0] + 1 for part in ranges) >= 4,
            f"effective CPU set {cpus} has fewer than four CPUs")
    return {"ancestors": samples, "cpuset_cpus_effective": cpus}


def read_process(pid, proc):
    require(type(pid) is int and pid > 0, f"invalid live PID {pid!r}")
    directory = proc / str(pid)
    stat = (directory / "stat").read_text().rsplit(") ", 1)[1].split()
    require(stat[0] not in {"Z", "X", "x"}, f"PID {pid} is not live")
    groups = (directory / "cgroup").read_text().splitlines()
    require(len(groups) == 1 and groups[0].startswith("0::"), f"PID {pid} lacks a unified cgroup")
    return {"pid": pid, "start_ticks": int(stat[19]), "cgroup": str(cgroup_path(groups[0][3:]))}


def observe_container(container, slice_path, inside, run, proc):
    cid, state = container["Id"], container["State"]
    require(state["Running"] and not state["Paused"] and not state["Restarting"]
            and state["Status"] == "running", f"{container['Name']} is not running")
    main = read_process(state["Pid"], proc)
    lines = run(*DOCKER, "top", cid, "-eo", "pid").splitlines()
    require(lines and lines[0].strip() == "PID", f"could not enumerate processes for {container['Name']}")
    pids = [int(line.strip()) for line in lines[1:]]
    require(state["Pid"] in pids and len(pids) == len(set(pids)),
            f"incomplete process list for {container['Name']}")
    processes = [read_process(pid, proc) for pid in pids]
    for process in processes:
        path = cgroup_path(process["cgroup"])
        included = path == slice_path or slice_path in path.parents
        require(included == inside, f"misplaced {container['Name']} PID {process['pid']}: {path}")
        require(f"docker-{cid}.scope" in path.parts,
                f"{container['Name']} PID {process['pid']} is outside its Docker scope: {path}")
    require(main == read_process(state["Pid"], proc) and main in processes,
            f"{container['Name']} changed process identity during verification")
    return {"id": cid, "name": container["Name"], "image": container["Image"],
            "main_pid": state["Pid"], "started_at": state["StartedAt"],
            "restart_count": container["RestartCount"], "processes": processes}


def verify(report, plan, release_bytes, release_dir, excluded, run=command, proc=Path("/proc"), root=Path("/sys/fs/cgroup")):
    running, jobs, fixture, slice_name = reviewed_services(plan, release_bytes, release_dir)
    info = json.loads(run(*DOCKER, "info", "--format", "{{json .}}"))
    require(info["ID"] and info["CgroupVersion"] == "2" and info["CgroupDriver"] == "systemd"
            and (root / "cgroup.controllers").is_file(),
            "verification requires the local systemd Docker host with cgroup v2")
    slice_path = cgroup_path(run("systemctl", "show", "--property=ControlGroup", "--value", slice_name))
    require(slice_path.name == slice_name, f"systemd returned the wrong control group for {slice_name}")
    report.update({"docker_daemon": info["ID"],
                   "boot_id": (proc / "sys/kernel/random/boot_id").read_text().strip(),
                   "slice": str(slice_path), "limits": limits(slice_path, root),
                   "services": {}, "one_shot_jobs": [], "excluded": {}})

    projects = plan["customer"]["compose_projects"]
    filters = [f"{INSTALLATION}={plan['installation']}"]
    filters.extend(f"{PROJECT}={project}" for project in projects.values())

    def enumerate_ids():
        observed = set()
        for label in filters:
            result = run(*DOCKER, "ps", "--all", "--no-trunc", "--filter", "label=" + label, "--format", "{{.ID}}")
            observed.update(result.splitlines())
        require(observed and all(re.fullmatch(r"[0-9a-f]{64}", cid) for cid in observed),
                "empty or invalid Docker container enumeration")
        return sorted(observed)

    ids = enumerate_ids()
    inspected = json.loads(run(*DOCKER, "inspect", "--type", "container", *ids))
    require(sorted(c["Id"] for c in inspected) == ids, "incomplete Docker inspect response")
    fixture_count = 0
    seen = set()
    for container in inspected:
        labels = container["Config"]["Labels"] or {}
        key = (labels.get(PROJECT), labels.get(SERVICE))
        name = "/".join(str(part) for part in key)
        if key == fixture and INSTALLATION not in labels:
            fixture_count += 1
            report["excluded"]["fixture"] = observe_container(container, slice_path, False, run, proc)
            continue
        require(key in running or key in jobs, f"unexpected installation container {container['Name']}")
        spec, image_ids = running[key] if key in running else (jobs[key], None)
        require(all(labels.get(k) == v for k, v in spec["labels"].items()),
                f"wrong installation identity for {name}")
        if key in jobs:
            state = container["State"]
            require(labels.get(ONEOFF, "").lower() == "true"
                    and state["Status"] == "exited" and state["ExitCode"] == 0
                    and state["Pid"] == 0, f"migration job still running or unsuccessful: {name}")
            report["one_shot_jobs"].append({"role": name, "id": container["Id"], "exit_code": 0})
            continue
        require(key not in seen, f"duplicate running role {name}")
        require(labels.get(ONEOFF, "").lower() == "false", f"unexpected one-off container for {name}")
        require(container["Image"] in image_ids, f"unexpected image ID for {name}")
        report["services"][name] = observe_container(container, slice_path, True, run, proc)
        seen.add(key)

    require(seen == set(running), f"missing roles: {sorted(set(running) - seen)}")
    require(fixture_count == 1, f"expected one live application fixture, found {fixture_count}")
    require(len(set(excluded.values())) == len(excluded), "external process IDs must be distinct")
    for role, pid in excluded.items():
        process = read_process(pid, proc)
        path = cgroup_path(process["cgroup"])
        require(path != slice_path and slice_path not in path.parents, f"misplaced {role} PID {pid}: {path}")
        require(read_process(pid, proc) == process, f"{role} changed process identity during verification")
        report["excluded"][role] = process

    require(enumerate_ids() == ids, "installation containers changed during verification")
    for record in (*report["services"].values(), report["excluded"]["fixture"]):
        require(all(read_process(p["pid"], proc) == p for p in record["processes"]),
                f"{record['name']} changed processes during verification")
    require(limits(slice_path, root) == report["limits"], "slice budget changed during verification")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("release_manifest", type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--event", required=True)
    parser.add_argument("--generator-pid", type=int)
    parser.add_argument("--observer-pid", type=int)
    args = parser.parse_args()

    report = {"format": "drost.sentry.deployed-resources.v1", "passed": False,
              "run_id": args.run_id, "event": args.event,
              "at": datetime.now(timezone.utc).isoformat(),
              "verifier_sha256": digest(Path(__file__).read_bytes())}
    try:
        data = args.plan.read_bytes()
        plan = json.loads(data)
        report.update({"plan_sha256": digest(data), "plan_digest": plan["digest"],
                       "installation": plan["installation"], "release": plan["customer"]["release"],
                       "dependency_manifest_sha256": plan["artifacts"]["dependency-manifest"]})
        excluded = {role: pid for role, pid in (("generator", args.generator_pid),
                                              ("observer", args.observer_pid)) if pid is not None}
        verify(report, plan, args.release_manifest.read_bytes(), args.release_manifest.parent, excluded)
        report["passed"] = True
    except subprocess.CalledProcessError as error:
        report["error"] = f"{error}: {error.stderr.strip()}"
    except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.TimeoutExpired) as error:
        report["error"] = str(error)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
