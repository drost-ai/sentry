#!/usr/bin/env python3
"""Finite lookup refinement: positive placement preferences, never absence."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path

VALUES = (None, "", "old", "new")

def global_read(legacy, native):
    if legacy is not None:
        return legacy
    found = [v for v in native if v is not None]
    return "DUPLICATE_ERROR" if len(found) > 1 else (found[0] if found else None)

def preferred(legacy, native, hint, fault=""):
    if legacy is not None and fault != "skip_legacy":
        return legacy
    if fault == "cached_row":
        return "old"
    if hint < len(native) and native[hint] is not None:
        return native[hint]
    if fault == "cache_miss":
        return None
    return global_read(legacy, native)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    states = [(l, n, h) for l, a, b, h in itertools.product(VALUES, VALUES, VALUES, range(3))
              for n in [(a, b)] if sum(x is not None for x in n) <= 1]
    assert all(preferred(l, n, h) == global_read(l, n) for l, n, h in states)
    controls = []
    for fault in ("skip_legacy", "cache_miss", "cached_row"):
        counterexample = next((dict(legacy=l, native=n, hint=h,
                                   expected=global_read(l, n), actual=preferred(l, n, h, fault))
                               for l, n, h in states
                               if preferred(l, n, h, fault) != global_read(l, n)), None)
        assert counterexample is not None, fault
        controls.append(dict(control=fault, detected=True, counterexample=counterexample))
    # This is an explicit assumption witness, not a claim of corruption
    # detection by a preferred read. Admissions/public ID queries stay global.
    witness = dict(legacy=None, native=["old", "new"], hint=0,
                   expected=global_read(None, ["old", "new"]),
                   actual=preferred(None, ["old", "new"], 0))
    assert witness["expected"] != witness["actual"]
    report = dict(format="drost.sentry.archive-placement-reference.v1", pass_=True,
                  states=len(states), controls=controls, uniqueness_assumption_witness=witness,
                  source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  claims=dict(finite_reference=True, inductive_go_sql_proof=False,
                              deadline_or_capacity_proof=False))
    (args.out / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))

if __name__ == "__main__":
    main()
