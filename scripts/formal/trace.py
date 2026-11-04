#!/usr/bin/env python3
"""Check a synthetic real-store trace against ReplayHistory using pinned TLC.

This verifies one observed finite trace, not all executions of the Go binary.
The input contains labels and outcomes only, never credentials or evidence.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys

import check

ROOT = Path(__file__).resolve().parents[2]
FIELDS = {"op", "seq", "value", "actor", "key", "through", "missing", "result",
          "receipt_floor", "request_history", "fingerprint", "history", "floor", "rows", "absent"}
RESULTS = {"", "accepted", "duplicate", "identity_conflict", "replay_below_floor",
           "idempotency_conflict", "conflict/stale_incarnation",
           "conflict/epoch_unregistered", "conflict/settlement_incomplete"}


def validate(data):
    if not isinstance(data, dict) or set(data) != {"format", "catalog", "writers", "binary_sha256", "steps"}:
        raise ValueError("unknown or missing trace fields")
    if data["format"] != "drost.sentry.replay-conformance.v1" or data["catalog"] not in ("bbolt", "postgresql"):
        raise ValueError("unknown trace format/catalog")
    if type(data["writers"]) is not int or data["writers"] not in (1, 3):
        raise ValueError("invalid writer mode")
    if not isinstance(data["binary_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", data["binary_sha256"]):
        raise ValueError("missing test-binary identity")
    if not isinstance(data["steps"], list) or not 10 <= len(data["steps"]) <= 128:
        raise ValueError("trace needs 10..128 bounded observations")
    for x in data["steps"]:
        if not isinstance(x, dict) or set(x) != FIELDS:
            raise ValueError("unknown or missing step fields")
        for key in ("seq", "through", "receipt_floor", "floor"):
            if type(x[key]) is not int or not 0 <= x[key] <= 4:
                raise ValueError("sequence outside this trace scope")
        for key in ("history", "request_history"):
            if type(x[key]) is not int or not 0 <= x[key] <= 1:
                raise ValueError("history outside this trace scope")
        for key in ("missing", "absent"):
            if not isinstance(x[key], list) or any(type(v) is not int or not 1 <= v <= 4 for v in x[key]) or len(set(x[key])) != len(x[key]):
                raise ValueError("invalid sequence set")
        if not isinstance(x["rows"], list) or len(x["rows"]) != 4 or any(v not in ("a", "b", "NONE") for v in x["rows"]):
            raise ValueError("invalid observed records")
        if x["op"] not in ("submit", "prepare", "settle", "snapshot", "restore", "restart") or x["result"] not in RESULTS:
            raise ValueError("unknown operation/result")
        if x["value"] not in ("", "a", "b") or x["actor"] not in ("", "owner", "other"):
            raise ValueError("unknown value/source label")
        for key, pattern in (("key", r"(?:k[1-9][0-9]?)?"), ("fingerprint", r"(?:f[1-9][0-9]?)?")):
            if not isinstance(x[key], str) or not re.fullmatch(pattern, x[key]):
                raise ValueError("invalid label")
        if x["op"] == "submit" and (x["seq"] == 0 or not x["value"]):
            raise ValueError("incomplete submission")
        if x["op"] == "prepare" and (not x["key"] or not x["fingerprint"] or not x["actor"] or x["through"] == 0):
            raise ValueError("incomplete request")
    coverage={(x["op"],x["result"]) for x in data["steps"]}
    required={("submit",v) for v in ("accepted","duplicate","identity_conflict","replay_below_floor")}
    required|={("settle",v) for v in ("accepted","duplicate","idempotency_conflict","conflict/stale_incarnation","conflict/epoch_unregistered","conflict/settlement_incomplete")}
    required|={(v,"") for v in ("snapshot","restore","restart")}
    if not required<=coverage:
        raise ValueError("trace omits required protocol outcomes")
    bodies={}
    for x in data["steps"]:
        if x["op"]=="prepare":
            key=(x["key"],x["through"],tuple(x["missing"]),x["request_history"])
            bodies.setdefault(key,set()).add(x["fingerprint"])
    if not any(len(v)>1 for v in bodies.values()):
        raise ValueError("trace omits a full-body fingerprint conflict")
    if not any(x["op"]=="settle" and x["result"]=="duplicate" and x["receipt_floor"]<x["floor"] for x in data["steps"]):
        raise ValueError("trace omits replay of an earlier committed key")
    return data


def tla(value, as_set=False):
    if type(value) is int:
        return str(value)
    if isinstance(value, str):
        return "TraceNone" if value == "NONE" else json.dumps(value)
    if isinstance(value, list):
        left, right = ("{", "}") if as_set else ("<<", ">>")
        return left + ", ".join(tla(v) for v in value) + right
    if isinstance(value, dict):
        return "[" + ", ".join(k + " |-> " + tla(v, k in ("missing", "absent")) for k, v in sorted(value.items())) + "]"
    raise ValueError("unsupported trace value")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--trace", type=Path, required=True)
    ap.add_argument("--tools", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--negative-control", action="store_true", help="deliberately alter one observed record; require a deadlock counterexample")
    args = ap.parse_args()
    with args.trace.open("rb") as source:
        raw = source.read((256 << 10) + 1)
    if len(raw) > 256 << 10:
        ap.error("trace exceeds the bounded input size")
    data = validate(json.loads(raw))
    observed = copy.deepcopy(data)
    if args.negative_control:
        first = next(x for x in data["steps"] if x["op"] == "submit" and x["result"] == "accepted")
        first["rows"][first["seq"] - 1] = "b" if first["value"] == "a" else "a"
    lock = json.loads((ROOT / "formal/tools.lock.json").read_text())
    expected = next(t["sha256"] for t in lock["tools"] if t["component"] == "tlc")
    jar = args.tools.resolve() / "tlc-1.7.4.jar"
    if not jar.is_file() or check.sha(jar) != expected:
        ap.error("pinned TLC jar missing or changed")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    model = out / "model"
    model.mkdir()
    shutil.copy2(ROOT / "formal/catalog/ReplayHistory.tla", model / "ReplayHistory.tla")
    shutil.copy2(ROOT / "formal/traces/ReplayConformance.tla", model / "ReplayConformance.tla")
    (out / "observed-trace.json").write_bytes(raw)
    (out / "checked-trace.json").write_text(json.dumps(data, indent=2) + "\n")
    (model / "ReplayTraceData.tla").write_text("---- MODULE ReplayTraceData ----\nEXTENDS Naturals, Sequences\nCONSTANT TraceNone\nTrace == " + tla(data["steps"]) + "\n====\n")
    keys = sorted({x["key"] for x in data["steps"] if x["key"]})
    fingerprints = sorted({x["fingerprint"] for x in data["steps"] if x["fingerprint"]})
    config = '''SPECIFICATION TraceSpec
CONSTANTS MaxSeq = 4
 MaxRestores = 1
 Values = {"a", "b"}
 Sources = {"owner", "other"}
 Owner = "owner"
 None = none
 TraceNone = none
 Fault = "none"
 Keys = %s
 Fingerprints = %s
INVARIANTS ReplayInvariant TraceType
CHECK_DEADLOCK TRUE
''' % (tla(keys, True), tla(fingerprints, True))
    (model / "ReplayConformance.cfg").write_text(config)
    hashes = {p.name: check.sha(p) for p in sorted(model.iterdir())}
    log = out / "check.log"
    code = check.run(["java", "-Xmx256m", "-XX:+UseParallelGC", "-cp", str(jar), "tlc2.TLC", "-workers", "1", "-seed", "1",
                      "-config", "ReplayConformance.cfg", "-metadir", str(out / "states"), "ReplayConformance.tla"],
                     model, log, {"PATH": os.defpath, "HOME": os.environ.get("HOME", ""), "TZ": "UTC"}, 60)
    text = log.read_text()
    match = re.search(r"([\d,]+) distinct states found", text)
    states = int(match[1].replace(",", "")) if match else None
    if args.negative_control:
        passed = code == 11 and "Deadlock reached." in text
    else:
        passed = check.verdict("model", code, text) and states == len(data["steps"]) + 1
    if any(check.sha(model / name) != digest for name, digest in hashes.items()):
        raise RuntimeError("trace model changed during checking")
    report = {"format": "drost.sentry.trace-check.v1", "pass": passed, "exit": code,
              "negative_control": args.negative_control, "catalog": observed["catalog"], "writers": observed["writers"],
              "observed_steps": len(data["steps"]), "distinct_states": states, "models": hashes,
              "trace_sha256": hashlib.sha256(raw).hexdigest(), "test_binary_sha256": observed["binary_sha256"],
              "runner_sha256": check.sha(Path(__file__)), "tlc_sha256": expected, "log_sha256": check.sha(log),
              "claim": "conformance of this observed storage trace only; no general Go refinement or provider restore proof"}
    (out / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report), flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
