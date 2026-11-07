#!/usr/bin/env python3
"""Pinned bounded single-writer admission checks and guard-removal controls."""
import argparse
import json
import shutil
import time
from pathlib import Path
from check import sha, run, verdict

ROOT = Path(__file__).resolve().parents[2]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tools", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    lock = json.loads((ROOT / "formal/tools.lock.json").read_text())
    pin = next(x for x in lock["tools"] if x["component"] == "tlc")
    jar = a.tools.resolve() / "tlc-1.7.4.jar"
    if not jar.is_file() or sha(jar) != pin["sha256"]:
        ap.error("pinned TLC absent or changed")
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    model = out / "model"
    shutil.copytree(ROOT / "formal/admission", model)
    hashes = {p.name: sha(p) for p in model.iterdir()}
    report = {
        "format": "drost.sentry.writer-admission-formal.v1",
        "models": hashes,
        "tool_lock_sha256": sha(ROOT / "formal/tools.lock.json"),
        "claims": {"bounded_model": True, "inductive_theorem": False,
                   "go_sql_refinement": False, "capacity_or_deadline_proof": False},
        "cases": [],
    }
    passed = True
    cases = ("Correct", "CorrectWide", "BadPreference", "BadCancelLeak", "BadFIFO", "BadParallel")
    for name in cases:
        kind = "model" if name.startswith("Correct") else "negative"
        log = out / (name + ".log")
        start = time.monotonic()
        code = run(["java", "-Xmx1g", "-XX:+UseParallelGC", "-cp", str(jar),
                    "tlc2.TLC", "-workers", "2", "-seed", "1", "-config",
                    name + ".cfg", "-metadir", str(out / (name + "-states")),
                    "WriterAdmission.tla"], model, log, {}, 120)
        ok = verdict(kind, code, log.read_text(), None if kind == "model" else "Invariant")
        passed &= ok
        row = {"case": name, "exit": code, "pass": ok,
               "seconds": round(time.monotonic() - start, 3), "log_sha256": sha(log)}
        report["cases"].append(row)
        report["pass"] = passed and len(report["cases"]) == len(cases)
        (out / "results.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(row), flush=True)
        if any(sha(model / n) != v for n, v in hashes.items()):
            raise RuntimeError("model changed")
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
