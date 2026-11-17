#!/usr/bin/env python3
"""Run pinned TLA+/TLAPS checks from an immutable copied model directory.

No network access or installation occurs here. Tool bootstrap is separate.
Outputs are never reused, proof fingerprints are disabled, and timeouts stop
only this runner's process group and remain failures in results.json.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
import tarfile

ROOT = Path(__file__).resolve().parents[2]
MODELS = ROOT / "formal/catalog"


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def verdict(kind, code, text, invariant=None):
    if kind in ("negative", "witness"):
        return code == 12 and f"Invariant {invariant} is violated." in text
    if kind == "proof":
        m = re.search(r"All (\d+) obligations proved\.", text)
        return code == 0 and m is not None and int(m[1]) > 0 and "[ERROR]" not in text
    return code == 0 and "Model checking completed. No error has been found." in text and "0 states left on queue" in text




def verify_package(tools, package, extracted=None):
    archive = tools / package["url"].rsplit("/", 1)[1]
    if not archive.is_file() or sha(archive) != package["sha256"]:
        raise ValueError("pinned proof-tool archive missing or changed")
    if extracted is None:
        extracted = tools / "tlaps-native"
    expected = set()
    with tarfile.open(archive) as tf:
        for member in tf.getmembers():
            rel = Path(member.name)
            if rel.is_absolute() or ".." in rel.parts:
                raise ValueError("unsafe archive path")
            if member.isdir():
                continue
            expected.add(str(rel))
            actual = extracted / rel
            if member.issym():
                if not actual.is_symlink() or os.readlink(actual) != member.linkname:
                    raise ValueError("proof-tool symlink differs: " + str(rel))
            elif member.isfile() or member.islnk():
                if actual.is_symlink() or not actual.is_file():
                    raise ValueError("proof-tool file missing: " + str(rel))
                stream = tf.extractfile(member)
                digest = hashlib.sha256()
                for part in iter(lambda: stream.read(1 << 20), b""):
                    digest.update(part)
                if sha(actual) != digest.hexdigest():
                    raise ValueError("proof-tool file differs: " + str(rel))
            else:
                raise ValueError("unexpected proof-tool archive member")
    actual = {str(p.relative_to(extracted)) for p in extracted.rglob("*") if p.is_file() or p.is_symlink()}
    if actual != expected:
        raise ValueError("proof-tool extraction contains missing or additional files")


def require_checks(config, module, kind, invariant):
    lines = [line.split("\\*", 1)[0].split() for line in config.splitlines()]
    invariants = {x for row in lines if row and row[0] in ("INVARIANT", "INVARIANTS") for x in row[1:]}
    properties = {x for row in lines if row and row[0] in ("PROPERTY", "PROPERTIES") for x in row[1:]}
    specs = [row[1] for row in lines if len(row) == 2 and row[0] == "SPECIFICATION"]
    if kind in ("negative", "witness"):
        required = {invariant}
    else:
        required = {"CatalogCore": {"InductiveInvariant", "Safety"}, "CatalogLanes": {"LaneInvariant", "LaneSafety"}, "RetryResults": {"RetryInvariant", "ResponseMatchesCommit"}, "ReplayHistory": {"ReplayInvariant", "HistorySafety"}, "RestoreBoundary": {"RestoreInvariant", "RestoreSafety"}, "BoundedSettlement": {"BoundedInvariant", "BoundedSafety"}, "TerminalRetirement": {"TerminalInvariant", "TerminalSafety"}, "ReceiptReferences": {"ReferenceInvariant", "ReferenceSafety"}, "LifecycleCohorts": {"CohortInvariant", "CohortSafety"}, "CohortPhases": {"PhaseInvariant", "PhaseSafety"}, "PreparedPublication": {"PublicationInvariant", "PublicationSafety"}, "PhysicalCollection": {"CollectionInvariant", "CollectionSafety"}, "IndexedWork": {"IndexedInvariant", "IndexedSafety"}, "SharedRelocation": {"RelocationInvariant", "RelocationSafety"}}[module]
    if not required <= invariants:
        raise ValueError("configuration omits required invariants: " + str(required - invariants))
    if len(specs) != 1 or specs[0] not in ("Spec", "LiveSpec", "LaneSpec", "RetrySpec", "ReplaySpec", "RestoreSpec", "BoundedSpec", "TerminalSpec", "ReferenceSpec", "CohortSpec", "PhaseSpec", "PublicationSpec", "CollectionSpec", "IndexedSpec", "RelocationSpec"):
        raise ValueError("configuration must name the expected specification")
    if specs[0] == "LiveSpec" and "DetectionProgress" not in properties:
        raise ValueError("liveness configuration omits DetectionProgress")


def run(cmd, cwd, log, env, timeout):
    with log.open("w") as f:
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=f,
                                stderr=subprocess.STDOUT, start_new_session=True)
        try:
            return proc.wait(timeout=timeout)
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            f.write("\nINCOMPLETE: " + type(exc).__name__ + "\n")
            return 124 if isinstance(exc, subprocess.TimeoutExpired) else 130


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--suite", choices=("quick", "models", "full", "proof", "indexed", "relocation"), default="quick")
    ap.add_argument("--tools", type=Path, required=True, help="isolated pinned tool directory")
    ap.add_argument("--out", type=Path, required=True, help="new output directory, must not exist")
    args = ap.parse_args()
    tools = args.tools.resolve()
    lock = json.loads((ROOT / "formal/tools.lock.json").read_text())
    tlc = next(t for t in lock["tools"] if t["component"] == "tlc")
    jar = tools / "tlc-1.7.4.jar"
    if not jar.is_file() or sha(jar) != tlc["sha256"]:
        ap.error("pinned TLC jar missing or hash differs")
    pm = next(t for t in lock["tools"] if t["component"] == "tlaps")
    pmroot = tools / "tlaps-native/tlapm"
    if args.suite in ("full", "proof", "relocation"):
        verify_package(tools, pm)
        for name, expected in pm["verified_files"].items():
            f = pmroot / name
            if not f.is_file() or sha(f) != expected:
                ap.error("pinned TLAPS component missing or changed: " + name)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    java_tmp = out / "java-tmp"
    java_tmp.mkdir(mode=0o700)
    snapshot = out / "model"
    snapshot.mkdir()
    for pattern in ("*.tla", "*.cfg"):
        for path in MODELS.glob(pattern):
            shutil.copy2(path, snapshot / path.name)
    hashes = {p.name: sha(p) for p in sorted(snapshot.iterdir())}
    env = {"PATH": str(pmroot / "lib/tlapm/backends/bin") + os.pathsep + os.defpath,
           "HOME": os.environ.get("HOME", ""), "LANG": "C.UTF-8", "TZ": "UTC"}
    jobs = []
    if args.suite not in ("proof", "indexed", "relocation"):
        jobs += [("CoreSmall", "CatalogCore", "model", None, 120),
                 ("CoreLive", "CatalogCore", "model", None, 120),
                 ("LanesSmall", "CatalogLanes", "model", None, 120)]
        jobs += [("Negative_" + x, "CatalogCore", "negative", "InductiveInvariant", 60)
                 for x in ("delete_unprocessed", "delete_claimed", "claim_deleting", "stale_owner", "prune_ahead", "duplicate_position")]
        jobs += [(x, "CatalogLanes", "negative", "LaneInvariant", 60)
                 for x in ("LanesStalePreparation", "LanesAbortedReceipt")]
        jobs += [("Witness" + x, "CatalogLanes", "witness", "No" + y + "Witness", 120)
                 for x, y in (("Overlap", "Overlap"), ("Publish", "Publication"), ("Delete", "Deletion"), ("Claim", "Claim"))]
        jobs += [("RetrySmall", "RetryResults", "model", None, 60),
                 ("RetryStaleError", "RetryResults", "negative", "RetryInvariant", 60),
                 ("RetryDuplicateResults", "RetryResults", "negative", "RetryInvariant", 60),
                 ("WitnessRetrySuccess", "RetryResults", "witness", "NoRetrySuccessWitness", 60)]
        jobs += [("ReplaySmall", "ReplayHistory", "model", None, 120)]
        jobs += [("ReplayFault_" + fault, "ReplayHistory", "negative", "ReplayInvariant", 120)
                 for fault in ("replay_floor", "rebind_key", "old_restore", "bad_absence", "foreign_owner", "rebind_record")]
        jobs += [("ReplayWitness" + label, "ReplayHistory", "witness", invariant, 120)
                 for label, invariant in (("Settled", "NoSettledHistoryWitness"), ("Compacted", "NoCompactedHistoryWitness"), ("Restore", "NoRestoredPendingWitness"))]
        jobs += [("RestoreSmall", "RestoreBoundary", "model", None, 60),
                 ("RestoreFault_unquiesced_restore", "RestoreBoundary", "negative", "RestoreInvariant", 60),
                 ("RestoreFault_unchecked_restore", "RestoreBoundary", "negative", "RestoreInvariant", 60),
                 ("RestoreWitness", "RestoreBoundary", "witness", "NoRestoreWitness", 60)]
        jobs += [("BoundedSmall", "BoundedSettlement", "model", None, 120)]
        jobs += [("BoundedFault_" + fault, "BoundedSettlement", "negative", "BoundedInvariant", 60)
                 for fault in ("unbound_key", "allow_closed_prefix", "stale_history", "foreign_source")]
        jobs += [("BoundedWitness" + label, "BoundedSettlement", "witness", invariant, 60)
                 for label, invariant in (("Retired", "NoRetiredReceiptWitness"), ("Restore", "NoRestoreWitness"))]
        jobs += [("TerminalSmall", "TerminalRetirement", "model", None, 60)]
        jobs += [("TerminalFault_" + fault, "TerminalRetirement", "negative", "TerminalInvariant", 60)
                 for fault in ("protection", "floor", "horizon", "counts")]
        jobs += [("TerminalWitness", "TerminalRetirement", "witness", "NoDirectWitness", 60)]
        jobs += [("ReferenceSmall", "ReceiptReferences", "model", None, 120),
                 ("ReferenceWitness", "ReceiptReferences", "witness", "NoRetirementWitness", 120)]
        jobs += [("ReferenceFault_"+fault, "ReceiptReferences", "negative", "ReferenceInvariant", 120)
                 for fault in ("missing_proof", "wrong_member", "keep_alias", "expire_live", "drop_unproved")]
        jobs += [("CohortSmall", "LifecycleCohorts", "model", None, 120),
                 ("CohortWitnessRetire", "LifecycleCohorts", "witness", "NoRetirementWitness", 60),
                 ("CohortWitnessException", "LifecycleCohorts", "witness", "NoExceptionWitness", 60)]
        jobs += [("CohortFault_" + fault, "LifecycleCohorts", "negative", "CohortInvariant", 60)
                 for fault in ("unconsumed", "no_frame", "wrong_locator", "stale_source", "stale_fence",
                               "guard", "stale_guard", "drop_exception", "wrong_payload", "counts")]
        jobs += [("CohortPhaseSmall", "CohortPhases", "model", None, 120),
                 ("CohortPhaseWitnessPartial", "CohortPhases", "witness", "NoPartialWitness", 60),
                 ("CohortPhaseWitnessRetire", "CohortPhases", "witness", "NoRetirementWitness", 60)]
        jobs += [("CohortPhaseFault_"+fault, "CohortPhases", "negative", "PhaseInvariant", 60)
                 for fault in ("no_receipt", "extra_phase", "protected", "unsettled", "early",
                               "resurrect", "wrong_refs", "drop_with_parts", "expire_pinned")]
        jobs += [("PublicationSmall", "PreparedPublication", "model", None, 120)]
        jobs += [("PublicationFault_"+fault, "PreparedPublication", "negative", "PublicationInvariant", 120)
                 for fault in ("owner", "history", "authority", "cancel", "early_visible", "missing_event",
                               "duplicate_position", "abort_receipt", "prepared_protection")]
        jobs += [("PublicationWitness"+label, "PreparedPublication", "witness", "No"+label+"Witness", 120)
                 for label in ("Overlap", "Published", "Retired")]
        jobs += [("CollectionSmall", "PhysicalCollection", "model", None, 120),
                 ("CollectionStaging", "PhysicalCollection", "model", None, 120)]
        jobs += [("CollectionFault_"+fault, "PhysicalCollection", "negative", "CollectionInvariant", 120)
                 for fault in ("read_pin", "stage_pin", "protection", "wrong_version", "no_intent",
                               "false_complete", "reap_live", "restore_delete", "restore_stage")]
        jobs += [("CollectionWitness"+label, "PhysicalCollection", "witness", "No"+label+"Witness", 120)
                 for label in ("Collected", "ReadRetirement", "Recovered")]
        if args.suite in ("full", "models"):
            jobs += [("CollectionMixed", "PhysicalCollection", "model", None, 180)]
            jobs += [("PublicationTwo", "PreparedPublication", "model", None, 180)]
            jobs += [("CohortPhaseTwo", "CohortPhases", "model", None, 180)]
            jobs += [("CohortSparse", "LifecycleCohorts", "model", None, 120)]
            jobs += [("ReferenceTwo", "ReceiptReferences", "model", None, 240)]
            jobs += [("ReplayTwo", "ReplayHistory", "model", None, 240)]
            jobs += [("CoreThree", "CatalogCore", "model", None, 240),
                     ("LanesTwo", "CatalogLanes", "model", None, 240)]
    if args.suite not in ("proof", "relocation"):
        jobs += [("IndexedSmall", "IndexedWork", "model", None, 180)]
        jobs += [("IndexedFault_"+fault, "IndexedWork", "negative", "IndexedInvariant", 60)
                 for fault in ("owner","rewind","defer","early_drop","disable","timer_loss",
                               "retry_age","cross_scope","split_cursor","retired","defer_advances")]
        jobs += [("IndexedWitness"+label, "IndexedWork", "witness", "No"+label+"Witness", 120)
                 for label in ("Committed","SparseRecovery","DisabledDrain","Rewind")]
    if args.suite in ("quick", "models", "full", "relocation"):
        jobs += [("RelocationSmall", "SharedRelocation", "model", None, 60)]
        jobs += [("RelocationFault_"+fault, "SharedRelocation", "negative", "RelocationInvariant", 60)
                 for fault in ("expired","read_pin","source_pin","stage_pin","history","no_intent","false_complete")]
        jobs += [("RelocationWitness"+label, "SharedRelocation", "witness", "No"+label+"Witness", 60)
                 for label in ("ProtectedCompaction","PinnedOldRead")]
    if args.suite == "relocation":
        jobs += [("SharedRelocationProof", "SharedRelocationProof", "proof", None, 180)]
    if args.suite in ("full", "proof"):
        found = {p.stem for p in snapshot.glob("*Proof.tla")}
        if found != {"CatalogProof", "CatalogLanesProof", "RetryResultsProof", "ReplayHistoryProof", "RestoreBoundaryProof", "BoundedSettlementProof", "TerminalRetirementProof", "CatalogPairPackingProof", "ReceiptReferencesProof", "LifecycleCohortsProof", "CohortPhasesProof", "PreparedPublicationProof", "PhysicalCollectionProof", "SharedRelocationProof"}:
            raise ValueError("proof module inventory changed; review dependency order")
        # Imported theorem statements are not a substitute for checking
        # their proof modules. Check this dependency chain separately.
        jobs += [(p, p, "proof", None, 180) for p in ("CatalogProof", "CatalogLanesProof", "RetryResultsProof", "ReplayHistoryProof", "RestoreBoundaryProof", "BoundedSettlementProof", "TerminalRetirementProof", "CatalogPairPackingProof", "ReceiptReferencesProof", "LifecycleCohortsProof", "CohortPhasesProof", "PreparedPublicationProof", "PhysicalCollectionProof", "SharedRelocationProof")]
    report = {"format": "drost.sentry.formal-run.v1", "suite": args.suite,
              "models": hashes, "tool_lock_sha256": sha(ROOT / "formal/tools.lock.json"),
              "claims": {"go_implementation_formally_refined": False,
                         "isabelle_certificates_replayed": False}, "cases": []}
    failed = False
    for name, module, kind, invariant, timeout in jobs:
        log = out / (name + ".log")
        if kind == "proof":
            cmd = [str(pmroot / "bin/tlapm"), "--strict", "--nofp", "--threads", "2",
                   "--prefer-stdlib", "--cache-dir", str(out / (name + "-cache")), module + ".tla"]
        else:
            require_checks((snapshot / (name + ".cfg")).read_text(), module, kind, invariant)
            cmd = ["java", "-Djava.io.tmpdir=" + str(java_tmp), "-Djava.rmi.server.hostname=127.0.0.1", "-Xmx1g", "-XX:+UseParallelGC", "-cp", str(jar), "tlc2.TLC",
                   "-workers", "2", "-seed", "1", "-config", name + ".cfg",
                   "-metadir", str(out / (name + "-states")), module + ".tla"]
        began = time.monotonic()
        code = run(cmd, snapshot, log, env, timeout)
        text = log.read_text()
        passed = verdict(kind, code, text, invariant)
        row = {"case": name, "kind": kind, "exit": code, "pass": passed,
               "seconds": round(time.monotonic() - began, 3), "log_sha256": sha(log)}
        if invariant:
            row["expected_invariant_violation"] = invariant
        m = re.search(r"([\d,]+) states generated, ([\d,]+) distinct states found, ([\d,]+) states left", text)
        if m:
            row.update(zip(("generated", "distinct", "queued"), (int(x.replace(",", "")) for x in m.groups())))
        m = re.search(r"All (\d+) obligations proved\.", text)
        if m:
            row["proved_obligations"] = int(m[1])
        report["cases"].append(row)
        failed |= not passed
        report["pass"] = not failed and len(report["cases"]) == len(jobs)
        (out / "results.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(row), flush=True)
        if any(sha(snapshot / n) != h for n, h in hashes.items()):
            raise RuntimeError("model snapshot changed during verification")
        if code == 130:
            break
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
