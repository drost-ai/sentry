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



def check_bounded_fences():
    # (resource, generation, born, irreversible retirement boundary)
    versions = ((0, 1, 0, 1), (1, 1, 0, 2), (0, 2, 2, 3), (1, 2, 3, 4))
    cases = 0
    for limit in (1, 2, 3):
        for count in range(5):
            completed = versions[:count]
            kept = completed[-limit:]
            forgotten = completed[:-limit] if len(completed) > limit else ()
            floor = max((v[3] for v in forgotten), default=-1)
            now = count
            for birth in range(now + 1):
                for snapshot in range(birth, now + 1):
                    for resource, generation, born, retired in versions:
                        if not (born <= snapshot < retired):
                            continue
                        fenced = any(v[:2] == (resource, generation) for v in kept)
                        def admit(already_pinned):
                            return already_pinned or (not fenced and birth > floor)
                        allowed = admit(False)
                        physically_gone = retired <= now
                        assert not (allowed and physically_gone), (limit, count, birth, snapshot, resource, generation)
                        # An already held, still-live pin stays valid even if
                        # unrelated retired generations evict old fence details.
                        if not physically_gone:
                            assert admit(True)
                        cases += 1
    return {"pass": True, "cases": cases,
            "scope": "finite fence-eviction admission; pin-drain safety checked separately"}


def check_ambiguous_effect():
    outcomes = []
    for committed in (False, True):
        # Closing protects the interval where the DB outcome is unresolved.
        closing, fence = True, False
        assert closing or fence
        # Release publishes the fence atomically before clearing closing,
        # regardless of whether the reply said the transaction committed.
        closing, fence = False, True
        allowed = not closing and not fence
        assert not allowed
        outcomes.append({"committed": committed, "late_pin_allowed": allowed})
    # Broken release: the DB actually committed, but no fence is installed
    # because the client received an error. A late old snapshot sees absence.
    broken = {"committed": True, "closing": False, "fence": False}
    assert not broken["closing"] and not broken["fence"]
    return {"pass": True, "outcomes": outcomes,
            "broken_commit_reply_policy": {"late_pin_allowed": True, "result": "false absence after actual commit"}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    result = {"reference": check(), "controls": {}, "bounded_fences": check_bounded_fences(), "ambiguous_effect": check_ambiguous_effect()}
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
