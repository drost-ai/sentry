#!/usr/bin/env python3
"""Finite reference only: two resources/readers and one backup/collector.

Does not verify Go, SQL locks, cryptography, deadlines or throughput. A late
snapshot access may explicitly expire; it may never read collected/reused data.
"""
import argparse
import dataclasses as dc
import json
from collections import deque
from pathlib import Path


@dc.dataclass(frozen=True)
class State:
    generations: tuple = (1, 1)
    retired: int = 0
    collected: int = 0
    closing: int = -1
    # A reader snapshot carries its observed generations. Pins are resource bits.
    snapshots: tuple = ((), ())
    pins: tuple = (0, 0)
    backup: bool = False
    # Successful access observations used by the safety assertion.
    access: tuple = ()


def successors(s, *, broken_late_pin=False, broken_pin_drain=False,
               broken_backup=False):
    for r in range(2):
        if not s.snapshots[r]:
            snapshots = list(s.snapshots)
            snapshots[r] = tuple(0 if s.collected & (1 << g) else
                                 s.generations[g] for g in range(2))
            yield f"begin{r}", dc.replace(s, snapshots=tuple(snapshots), access=())
        else:
            snapshots, pins = list(s.snapshots), list(s.pins)
            snapshots[r], pins[r] = (), 0
            yield f"end{r}", dc.replace(s, snapshots=tuple(snapshots),
                                      pins=tuple(pins), access=())
            for g in range(2):
                seen = s.snapshots[r][g]
                if not seen:
                    continue
                # Closing and completed-generation fences reject a first pin
                # from an old snapshot. An already-held pin remains valid.
                pinned = bool(s.pins[r] & (1 << g))
                safe_first = (s.closing != g and
                              not s.collected & (1 << g) and
                              seen == s.generations[g])
                if not pinned and not safe_first and not broken_late_pin:
                    continue  # explicit snapshot-expired, never absence
                pins = list(s.pins)
                pins[r] |= 1 << g
                yield f"read{r}/{g}", dc.replace(s, pins=tuple(pins),
                                               access=(g, seen))
    for g in range(2):
        bit = 1 << g
        if not s.retired & bit and not s.collected & bit:
            yield f"retire{g}", dc.replace(s, retired=s.retired | bit, access=())
        if (s.retired & bit and not s.collected & bit and s.closing < 0
                and (not s.backup or broken_backup)):
            yield f"close{g}", dc.replace(s, closing=g, access=())
        if s.closing == g:
            yield f"cancel{g}", dc.replace(s, closing=-1, access=())
            if not any(p & bit for p in s.pins) or broken_pin_drain:
                yield f"collect{g}", dc.replace(s, collected=s.collected | bit,
                                                closing=-1, access=())
        if s.collected & bit:
            generations = list(s.generations)
            if generations[g] < 2:
                generations[g] += 1
                yield f"reuse{g}", dc.replace(s, generations=tuple(generations),
                                              collected=s.collected & ~bit,
                                              retired=s.retired & ~bit, access=())
    if not s.backup and s.closing < 0:
        yield "backup_begin", dc.replace(s, backup=True, access=())
    elif s.backup:
        yield "backup_end", dc.replace(s, backup=False, access=())


def invariant(s):
    if s.access:
        g, seen = s.access
        if s.collected & (1 << g) or seen != s.generations[g]:
            return "read collected or reused generation"
    for r, pin in enumerate(s.pins):
        for g in range(2):
            if pin & (1 << g):
                if s.collected & (1 << g):
                    return "collected a pinned resource"
                if s.snapshots[r][g] != s.generations[g]:
                    return "reused a pinned generation"
    if s.backup and s.closing >= 0:
        return "collector crossed backup snapshot"


def check(**options):
    todo = deque([(State(), ())])
    visited = {State()}
    edges = 0
    progress = {"unrelated_reader_while_closing": False,
                "unrelated_pin_does_not_block_collection": False,
                "cancel_releases_closing": False}
    while todo:
        state, path = todo.popleft()
        for name, nxt in successors(state, **options):
            edges += 1
            witness = path + (name,)
            if error := invariant(nxt):
                return {"pass": False, "error": error, "witness": witness}
            if state.closing >= 0 and name.startswith("read"):
                progress["unrelated_reader_while_closing"] = True
            if name.startswith("collect") and any(state.pins):
                progress["unrelated_pin_does_not_block_collection"] = True
            if name.startswith("cancel") and nxt.closing < 0:
                progress["cancel_releases_closing"] = True
            if nxt not in visited:
                visited.add(nxt)
                todo.append((nxt, witness))
    assert all(progress.values()), progress
    return {"pass": True, "states": len(visited), "transitions": edges,
            "reachable_progress": progress}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    result = {"reference": check(), "controls": {}}
    for name in ["broken_late_pin", "broken_pin_drain", "broken_backup"]:
        result["controls"][name] = check(**{name: True})
        assert not result["controls"][name]["pass"], name
    result["scope"] = "finite reference; no Go/SQL, lock, deadline or capacity proof"
    out = Path(args.out)
    out.mkdir(exist_ok=False, parents=True)
    (out / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
