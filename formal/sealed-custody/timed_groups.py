#!/usr/bin/env python3
"""Finite two-group clock/publication model; atomicity/authenticity are assumptions."""
from dataclasses import dataclass, replace
from collections import deque
from pathlib import Path
import json

QUEUED = (0, 1)
FROZEN_BOUND = (2, 2)

@dataclass(frozen=True)
class Token:
    history: int
    worker: int
    versions: tuple
    overdue: tuple

@dataclass(frozen=True)
class State:
    now: int = 1
    policy: int = 2
    history: int = 0
    worker: int = 0
    claimed: tuple = (False, False)
    versions: tuple = (0, 0)
    overdue: tuple = (-1, -1)
    committed: tuple = (-1, -1)
    prepared: Token | None = None
    rows: tuple = ((("pending", "queued", 0),), (("pending", "queued", 1),))
    journal: tuple = ()
    reference_journal: tuple = ()


def at(xs, i, value):
    return xs[:i] + (value,) + xs[i+1:]


def resolved(s, i):
    result = (("pending", "queued", QUEUED[i]),)
    if s.overdue[i] >= 0:
        result += (("overdue", "overdue", s.overdue[i]),)
    if s.committed[i] >= 0:
        transition = "recovered" if s.overdue[i] >= 0 else "committed"
        result += (("committed", transition, s.committed[i]),)
    return result


def check(s):
    for i in range(2):
        assert resolved(s, i) == s.rows[i], ("history refinement", i, s)
        if s.overdue[i] >= 0:
            assert s.overdue[i] >= QUEUED[i] + FROZEN_BOUND[i], ("frozen deadline", s)
        times = [entry[2] for entry in s.rows[i]]
        assert times == sorted(times), ("clock order", s)
    assert s.journal == s.reference_journal, ("atomic exact events", s)


def can_publish(s, bug):
    p = s.prepared
    if p is None or not all(s.claimed) or p.history != s.history or p.worker != s.worker:
        return False
    # A terminal retry emits nothing; retained proof history is independent.
    if all(v >= 0 for v in s.committed):
        return True
    for i in range(2):
        if (bug != "omit_second_version" or i != 1) and p.versions[i] != s.versions[i]:
            return False
        if s.now >= QUEUED[i] + FROZEN_BOUND[i] and s.overdue[i] < 0:
            return False
    return True


def step(s, op, bug=""):
    name, *args = op
    d = s
    if name == "tick" and s.now < 4:
        d = replace(s, now=s.now+1)
    elif name == "policy" and s.policy == 2:
        d = replace(s, policy=1)
    elif name == "restore" and s.history == 0:
        d = replace(s, history=1)
    elif name == "takeover" and s.worker == 0:
        d = replace(s, worker=1)
    elif name == "claim":
        i, = args
        if not s.claimed[i]:
            d = replace(s, claimed=at(s.claimed, i, True), versions=at(s.versions, i, s.versions[i]+1))
    elif name == "prepare" and all(s.claimed):
        p = Token(s.history, s.worker, s.versions, s.overdue)
        if p != s.prepared:
            d = replace(s, prepared=p)
    elif name == "overdue":
        i, = args
        bound = s.policy if bug == "live_bound" else FROZEN_BOUND[i]
        if s.committed[i] < 0 and s.overdue[i] < 0 and s.now >= QUEUED[i]+bound:
            event = (i, 2, "overdue", "overdue", s.now)
            d = replace(s, overdue=at(s.overdue, i, s.now), versions=at(s.versions, i, s.versions[i]+1), rows=at(s.rows, i, s.rows[i]+(("overdue", "overdue", s.now),)), journal=s.journal+(event,), reference_journal=s.reference_journal+(event,))
    elif name in ("publish", "publish_fail") and can_publish(s, bug):
        terminal = all(v >= 0 for v in s.committed)
        if name == "publish_fail" and bug != "partial_commit":
            return None # a failed transaction has no observation at any group
        if terminal and bug != "repeat_frames":
            return None
        actual, reference, rows, commits = s.journal, s.reference_journal, s.rows, s.committed
        for i in range(2):
            prior_overdue = s.prepared.overdue[i] >= 0
            transition = "recovered" if prior_overdue else "committed"
            actual += ((i, 3 if prior_overdue else 2, "committed", transition, s.now),)
            commits = at(commits, i, s.now)
            if name == "publish_fail" and bug == "partial_commit":
                break
            current_transition = "recovered" if s.overdue[i] >= 0 else "committed"
            reference += ((i, len(rows[i])+1, "committed", current_transition, s.now),)
            rows = at(rows, i, rows[i]+(("committed", current_transition, s.now),))
        d = replace(s, committed=commits, rows=rows, journal=actual, reference_journal=reference)
    if d == s:
        return None
    check(d)
    return d


def operations():
    return [("tick",), ("policy",), ("restore",), ("takeover",), ("claim",0), ("claim",1), ("prepare",), ("overdue",0), ("overdue",1), ("publish",), ("publish_fail",)]


def explore():
    initial = State()
    seen = {initial}
    queue = deque([(initial, 0)])
    transitions = 0
    cap, depth_limit = 100000, 25
    truncated = False
    deepest = 0
    while queue:
        s, depth = queue.popleft()
        deepest = max(deepest, depth)
        if depth == depth_limit:
            truncated = True
            continue
        for op in operations():
            d = step(s, op)
            if d is not None:
                transitions += 1
                if d not in seen:
                    if len(seen) < cap:
                        seen.add(d); queue.append((d, depth+1))
                    else:
                        truncated = True
    return dict(retained_states=len(seen), checked_transitions=transitions, depth_limit=depth_limit, deepest_retained=deepest, cap=cap, truncated=truncated)


def negative(name, prefix, op, bug):
    s = State()
    for action in prefix:
        s = step(s, action) or s
    try:
        step(s, op, bug)
    except AssertionError as exc:
        return dict(name=name, prefix=prefix, operation=op, broken_variant=bug, assertion=exc.args[0][0])
    raise AssertionError("negative control was not decisive: " + name)


def main():
    claimed = [("claim",0),("claim",1),("prepare",)]
    negatives = [
        negative("later policy cannot reinterpret queued deadline", [("policy",)], ("overdue",0), "live_bound"),
        negative("late second-group overdue invalidates all staged frames", claimed+[("tick",),("tick",),("overdue",0),("prepare",),("overdue",1)], ("publish",), "omit_second_version"),
        negative("failure after first group has no partial visibility", claimed, ("publish_fail",), "partial_commit"),
        negative("terminal retry emits no frames", claimed+[("publish",)], ("publish",), "repeat_frames"),
    ]
    result = dict(scope="finite timed two-group reference check; perfect authentication and atomic database transactions assumed; no source/SQL/liveness/capacity proof", exploration=explore(), decisive_negatives=negatives)
    Path(__file__).with_name("timed-groups-results.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(dict(exploration=result["exploration"], decisive_negatives=len(negatives))))

if __name__ == "__main__":
    main()
