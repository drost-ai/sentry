#!/usr/bin/env python3
"""Bounded reference model: native key ranges, cached heads and history fences.

This is not verification of Go, SQL, cryptography, scheduling or throughput.
"""
import argparse
import collections
import dataclasses
import json
from pathlib import Path

@dataclasses.dataclass(frozen=True)
class State:
    keys: int = 1
    history: int = 0
    generation: int = 0
    revision: int = 0
    prepared: tuple | None = None
    published: tuple | None = None
    cached: tuple | None = None


def certificate(s):
    members = [key for key in range(3) if s.keys & (1 << key)]
    if not members or len(members) != max(members) - min(members) + 1:
        return None
    return (s.history, s.generation, s.revision, min(members), max(members))


def successors(s, broken):
    p = certificate(s)
    if p is not None:
        yield "prepare", dataclasses.replace(s, prepared=p)
    if s.prepared is not None and s.prepared[:3] == (s.history, s.generation, s.revision):
        yield "publish", dataclasses.replace(s, published=s.prepared)
    if s.published is not None:
        # Authentication is immutable; current-scope checks are never cached.
        yield "authenticate/cache", dataclasses.replace(s, cached=s.published)
    if s.revision < 2:
        for key in range(3):
            head = s.published if broken == "mutation" else None
            yield f"toggle key {key}", dataclasses.replace(
                s, keys=s.keys ^ (1 << key), revision=s.revision if broken == "mutation" else s.revision + 1, published=head)
    if s.history == 0:
        yield "restore alternate history", dataclasses.replace(s, keys=4, history=1, revision=0)
    if s.generation == 0:
        yield "drop/reuse binding", dataclasses.replace(s, keys=4, generation=1, revision=0)
    # An aborted publication has no durable effect; retaining an authenticated
    # immutable cache value cannot make it current without a matching binding.
    yield "rollback", s


def violation(s, broken):
    head = s.published
    if head is None:
        return False
    valid = (broken == "history" or head[0] == s.history)
    valid &= (broken == "generation" or head[1] == s.generation)
    valid &= head[2] == s.revision
    if not valid:
        return False  # Unknown/stale head means a conservative real probe.
    return any(s.keys & (1 << key) and not head[3] <= key <= head[4] for key in range(3))


def explore(broken=None, depth=7):
    initial = State()
    queue = collections.deque([(initial, ())])
    seen = {initial}
    transitions = 0
    while queue:
        s, trace = queue.popleft()
        if violation(s, broken):
            return len(seen), transitions, list(trace)
        if len(trace) == depth:
            continue
        for action, new in successors(s, broken):
            transitions += 1
            if new not in seen:
                seen.add(new)
                queue.append((new, trace + (action,)))
    return len(seen), transitions, None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    states, transitions, witness = explore()
    assert witness is None, witness
    negatives = {}
    for omitted in ("mutation", "history", "generation"):
        _, _, witness = explore(omitted)
        assert witness is not None, omitted
        negatives[omitted] = witness
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    result = dict(pass_reference=True, depth=7, states=states, transitions=transitions,
                  missing_guard_witnesses=negatives,
                  limits="Finite reference only; assumes authenticated immutable heads and atomic backend mutation/publication.")
    (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))

if __name__ == "__main__":
    main()
