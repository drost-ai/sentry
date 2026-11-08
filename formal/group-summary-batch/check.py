#!/usr/bin/env python3
"""Bounded protocol refinement, not execution or proof of the Go implementation.

One group, one writer transaction, two mutable retained raw handles, one user
savepoint plus scope entrance, revisions 1..3, pending counts 0..2, depth <= 6.
Two initial worlds: existing group and absent group with deferred native claims.
Backend snapshot isolation and atomic abort are assumptions, not proved here.
"""
from collections import deque
from copy import deepcopy
from dataclasses import dataclass, field
import json

MAX_REV = 3
DEPTH = 6

# Canonical/reversible DTO encoding is abstracted as (revision, pending, retired).
@dataclass
class Sim:
    buffered: bool
    committed: object
    omit_placeholder: bool = False
    omit_fingerprint: bool = False
    omit_sticky: bool = False
    boxes: list = field(default_factory=list)
    entries: list = field(default_factory=list)  # (pending, deleted, box index)
    overlay: object = None
    undo: list = field(default_factory=list)
    handles: list = field(default_factory=lambda: [None, None])
    mark: object = None
    buf: object = None                       # (DTO, dirty, raw fingerprint)
    active: bool = True
    disabled: bool = False
    failed: bool = False
    native_retired: bool = False
    native_claims: bool = False

    def __post_init__(self):
        if not self.boxes:
            self.boxes = [self.committed]    # mutable cached committed read

    def current(self):
        if self.overlay is None:
            return self.boxes[0]
        pending, deleted, box = self.entries[self.overlay]
        if pending:
            raise AssertionError("unmaterialized placeholder observed")
        return None if deleted else self.boxes[box]

    def current_box(self):
        if self.overlay is None:
            return 0 if self.boxes[0] is not None else None
        pending, deleted, box = self.entries[self.overlay]
        if pending:
            raise AssertionError("unmaterialized raw handle")
        return None if deleted else box

    def write_entry(self, value=None, pending=False, deleted=False):
        self.undo.append(self.overlay)
        box = None
        if not pending and not deleted:
            box = len(self.boxes)
            self.boxes.append(value)
        self.overlay = len(self.entries)
        self.entries.append((pending, deleted, box))

    def materialize(self):
        if self.buffered and self.active and not self.disabled and self.buf:
            value, dirty, fingerprint = self.buf
            if dirty:
                self.write_entry(value)
                self.buf = (value, False, value)

    def expose(self):
        if self.buffered and self.active and not self.disabled:
            self.materialize()
            self.buf = None

    def typed(self):
        if self.buffered and self.active and not self.disabled:
            if self.buf:
                value, dirty, fingerprint = self.buf
                if dirty or self.omit_fingerprint or self.current() == fingerprint:
                    return value
                self.buf = None
            value = self.current()
            if value is not None:
                self.buf = (value, False, value)
            return value
        return self.current()

    def put_typed(self, value):
        if self.buffered and self.active and not self.disabled:
            if not self.omit_placeholder:
                self.write_entry(pending=True)
            self.buf = (value, True, None)
        else:
            self.write_entry(value)

    def rollback(self, mark):
        self.buf = None
        while len(self.undo) > mark:
            self.overlay = self.undo.pop()

    def capacity_claims(self):
        # Mirrors the direct presence observation used by freeGroupSlots:
        # two deferred native slot claims count only if their summary overlay
        # marker exists and is not a deletion. It does not force serialization.
        present = self.overlay is not None and not self.entries[self.overlay][1]
        return 2 if self.native_claims and present else 0

    def step(self, op):
        if op == "typed":
            return self.typed(), False
        if op.startswith("raw") and op[-1:] in ("0", "1") and op[:3] == "raw":
            self.expose()
            slot = int(op[-1])
            self.handles[slot] = self.current_box()
            return self.current(), False
        if op == "share":
            self.expose()
            return self.current(), False
        if op.startswith("handle"):
            box = self.handles[int(op[-1])]
            return None if box is None else self.boxes[box], False
        if op.startswith("mut"):
            slot, count = int(op[3]), int(op[5])
            box = self.handles[slot]
            value = self.boxes[box]
            self.boxes[box] = (value[0], count, value[2])
            return None, False
        if op == "inc":
            value = self.typed()
            self.put_typed((value[0] + 1, value[1] + 1, value[2]))
            return None, False
        if op == "create":
            self.native_claims = True
            self.put_typed((1, 0, False))
            return None, False
        if op.startswith("put"):
            self.expose()                 # central generic-write interceptor
            self.write_entry((1, int(op[-1]), False))
            return None, False
        if op == "delete":
            self.expose()
            self.write_entry(deleted=True)
            return None, False
        if op == "save":
            self.materialize()
            self.mark = len(self.undo)
            return "savepoint", False
        if op == "rollback":
            self.rollback(self.mark)
            return None, False
        if op == "fallback":
            self.expose()
            self.disabled = True
            return None, False
        if op == "retire":
            self.native_retired = True   # immediate native mutation, uncommitted
            self.expose()                # native retire's read-cache boundary
            value = self.typed()
            self.put_typed((value[0] + 1, value[1], True))
            return None, False
        if op == "capacity":
            return self.capacity_claims(), False
        if op == "snapshot":
            return (self.committed, False), False  # backend isolation assumption
        if op == "end":
            self.materialize()
            self.active = False
            self.buf = None
            return "scope_success", False
        if op == "error":
            self.active = False
            self.buf = None
            self.rollback(0)
            if not self.omit_sticky:
                self.failed = True
            return "scope_error", False
        if op == "panic":
            self.active = False
            self.buf = None
            if not self.omit_sticky:
                self.failed = True
            return "recovered_scope_panic", False
        if op == "commit":
            pending = self.overlay is not None and self.entries[self.overlay][0]
            # Final marker firewall is kept even in the omitted-sticky control.
            if self.failed or pending:
                return ("abort", self.committed, False), True
            value = self.committed if self.overlay is None else self.current()
            return ("commit", value, self.native_retired), True
        raise AssertionError(op)

    def key(self):
        # Canonicalize reachable object identities; retained handles and undo
        # references remain aliases, while unreachable allocation history drops.
        box_ids, entry_ids, box_values, entry_values = {}, {}, [], []
        def box_id(old):
            if old is None:
                return None
            if old not in box_ids:
                box_ids[old] = len(box_values)
                box_values.append(self.boxes[old])
            return box_ids[old]
        def entry_id(old):
            if old is None:
                return None
            if old not in entry_ids:
                pending, deleted, box = self.entries[old]
                entry_ids[old] = len(entry_values)
                entry_values.append((pending, deleted, box_id(box)))
            return entry_ids[old]
        overlay = entry_id(self.overlay)
        cached = box_id(0)
        handles = tuple(box_id(x) for x in self.handles)
        undo = tuple(entry_id(x) for x in self.undo)
        return (self.committed, overlay, cached, handles, undo,
                tuple(box_values), tuple(entry_values), self.mark, self.buf,
                self.active, self.disabled, self.failed, self.native_retired,
                self.native_claims)


def operations(reference):
    if reference.failed:
        return ["commit"]           # reads after a failed Tx are not promised
    if not reference.active:
        return ["commit"]
    out = ["typed", "raw0", "raw1", "share", "put0", "put1", "delete",
           "capacity", "snapshot", "end", "panic"]
    value = reference.current()
    if value is None and not reference.native_claims:
        out.append("create")
    if value is not None and value[0] < MAX_REV and value[1] < 2 and not value[2]:
        out.append("inc")
    if value is not None and value[0] < MAX_REV and not value[2]:
        out.append("retire")
    if reference.native_retired:
        out.append("error")          # nontrivial sticky control: native effect
    if reference.mark is None:
        out.append("save")
    elif reference.mark <= len(reference.undo):
        out.append("rollback")
    if not reference.disabled:
        out.append("fallback")
    for slot, box in enumerate(reference.handles):
        if box is not None and reference.boxes[box] is not None:
            out.append(f"handle{slot}")
            for count in (0, 1, 2):
                if reference.boxes[box][1] != count:
                    out.append(f"mut{slot}:{count}")
    return out


def explore(control=None):
    queue = deque()
    seen = set()
    for initial in ((1, 0, False), None):
        a = Sim(False, initial)
        b = Sim(True, initial,
                omit_placeholder=control == "placeholder",
                omit_fingerprint=control == "fingerprint",
                omit_sticky=control == "sticky")
        queue.append((a, b, ()))
        seen.add((a.key(), b.key()))
    transitions = observations = commits = 0
    while queue:
        a, b, trace = queue.popleft()
        if len(trace) == DEPTH:
            continue
        for op in operations(a):
            # The omitted-sticky control must demonstrate data/native-effect
            # escape, rather than just accepting an otherwise empty panic Tx.
            if control == "sticky" and op == "panic" and not a.native_retired:
                continue
            aa, bb = deepcopy(a), deepcopy(b)
            transitions += 1
            left, terminal = aa.step(op)
            try:
                right, other_terminal = bb.step(op)
            except AssertionError as err:
                return {"control": control, "states": len(seen),
                        "transitions": transitions, "witness": trace + (op,),
                        "reference": left, "candidate_error": str(err)}
            observations += 1
            if left != right or terminal != other_terminal:
                return {"control": control, "states": len(seen),
                        "transitions": transitions, "witness": trace + (op,),
                        "reference": left, "candidate": right}
            if terminal:
                commits += 1
                continue
            key = (aa.key(), bb.key())
            if key not in seen:
                seen.add(key)
                queue.append((aa, bb, trace + (op,)))
    return {"control": control, "states": len(seen),
            "transitions": transitions, "observations": observations,
            "terminal_commits_or_aborts": commits, "depth": DEPTH,
            "refines_within_bounds": True}


def main():
    results = [explore()]
    assert results[0].get("refines_within_bounds"), results[0]
    for control in ("placeholder", "fingerprint", "sticky"):
        result = explore(control)
        assert "witness" in result, result
        results.append(result)
    rendered = json.dumps(results, indent=2)
    with open("results.json", "w", encoding="utf-8") as output:
        output.write(rendered + "\n")
    print(rendered)


if __name__ == "__main__":
    main()
