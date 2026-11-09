#!/usr/bin/env python3
"""Bounded refinement exploration. Perfect authentication/atomicity are assumptions."""
from collections import deque
from dataclasses import dataclass, replace
from pathlib import Path
import json


def bits(mask):
    return (i for i in range(3) if mask & (1 << i))


def changed(seq, i, value):
    return seq[:i] + (value,) + seq[i + 1:]


@dataclass(frozen=True)
class Token:
    history: int
    gv: int
    xv: int
    root: tuple
    original: int
    native: int
    sparse: int


@dataclass(frozen=True)
class Ref:
    status: tuple
    assignment: tuple
    history: tuple
    owners: tuple
    raw: int
    alive: int


@dataclass(frozen=True)
class State:
    maximum: int
    count: int
    sealed_count: int
    phase: int                 # 0 open, 1 sealed, 2 raw retired, 3 derived retired
    current_history: int
    admission_enabled: bool
    unclaimed: int
    assigned: tuple
    committed: tuple
    excluded: int
    pending_count: int
    committed_count: int
    excluded_count: int
    original: tuple
    prepared: tuple
    done: tuple
    proof_origin: tuple
    proof_root: tuple
    gv: int
    xv: int
    override_status: tuple
    override_assignment: tuple
    override_history: tuple
    exception_raw: int
    exception_alive: int
    owners: tuple
    owner_seen: tuple
    requeued: int
    ref: Ref
    incarnation: str = "admit-A"
    sealed_root: tuple | None = None
    proof_members: tuple = (0, 0)


def initial(maximum):
    # Two actual admissions are the initial durable fixture; a third may join
    # only before seal. Opaque IDs deliberately do not match their ordinals.
    r = Ref((1, 1, 0), (-1, -1, -1), (("q0",), ("q1",), ()), (0, 0, 0), 3, 3)
    return State(maximum, 2, 0, 0, 0, True, 3, (0, 0), (0, 0), 0,
                 2, 0, 0, (0, 0), (None, None), (False, False), (None, None),
                 (None, None), 1, 1, (0, 0, 0), (-1, -1, -1), ((), (), ()),
                 0, 0, (0, 0, 0), (0, 0, 0), 0, r)


def admission_root(incarnation, n):
    return ("structural-v1", "catalog-A", incarnation, 7,
            "target-T", "class-C", tuple(f"{i}@{incarnation}" for i in ("opaque-z", "opaque-a", "opaque-q")[:n]))


def root(s):
    # Sealing computes/stores the complete authenticated manifest commitment.
    # Publication reads this aggregate; it does not rebuild member facts.
    return s.sealed_root if s.phase else admission_root(s.incarnation, s.count)


def sparse(s, claim):
    return sum(1 << i for i in bits(s.excluded)
               if s.override_assignment[i] == claim and s.override_status[i] == 1
               and s.exception_alive & (1 << i))


def token(s, claim):
    return Token(s.current_history, s.gv, s.xv, root(s), s.original[claim],
                 s.assigned[claim], sparse(s, claim))


def native_needed(s, claim):
    return s.committed[claim] & ~s.excluded if s.phase < 3 else 0


def observe(s, i, bug=None):
    bit = 1 << i
    if i >= s.count:
        return None
    if bug == "read_process_flag" and not s.admission_enabled:
        return "integrity-error"
    if s.excluded & bit:
        if not s.exception_alive & bit:
            return None
        return (s.override_status[i], s.override_assignment[i], s.override_history[i],
                bool(s.exception_raw & bit), s.owners[i])
    if s.phase >= 3:
        return None
    for k in range(2):
        if s.committed[k] & bit:
            if (s.proof_origin[k] is None or s.proof_root[k] != root(s)
                    or not s.proof_members[k] & bit):
                return "integrity-error"
            if bug == "rebind_committed_to_current_history" and s.proof_origin[k] != s.current_history:
                return "integrity-error"
            return (2, k, (f"q{i}", f"c{k}@h{s.proof_origin[k]}"), s.phase < 2, s.owners[i])
    owner = next((k for k in range(2) if s.assigned[k] & bit), -1)
    return (1, owner, (f"q{i}",), s.phase < 2, s.owners[i])


def reference_observe(r, i):
    if not r.alive & (1 << i):
        return None
    return (r.status[i], r.assignment[i], r.history[i], bool(r.raw & (1 << i)), r.owners[i])


def legal(s, op, bug=None):
    name, *args = op
    if name == "admit":
        return s.admission_enabled and s.count < s.maximum and (s.phase == 0 or bug == "late_admission")
    if name == "seal": return s.phase == 0
    if name == "toggle": return True
    if name == "restore": return s.current_history == 0
    if name == "hold":
        i, owner = args
        o = observe(s, i)
        return isinstance(o, tuple) and o[3] and not s.owner_seen[i] & (1 << owner)
    if name == "release":
        i, owner = args
        return bool(s.owners[i] & (1 << owner))
    if name == "materialize":
        i, = args
        return i < s.count and not s.excluded & (1 << i) and s.phase < 3
    if name == "claim":
        k, mask = args
        return s.phase == 1 and not s.original[k] and mask != 0 and mask & s.unclaimed == mask
    if name == "assign_exception":
        i, k = args
        return (s.phase >= 1 and not s.original[k] and s.excluded & (1 << i)
                and s.exception_alive & (1 << i) and s.exception_raw & (1 << i)
                and s.override_status[i] == 1 and s.override_assignment[i] == -1)
    if name == "requeue":
        i, = args
        return (s.excluded & (1 << i) and s.exception_alive & (1 << i)
                and s.exception_raw & (1 << i) and not s.requeued & (1 << i))
    if name == "supersede":
        a, b = args
        return s.phase == 1 and bool(s.assigned[a]) and not s.original[b]
    if name == "skip":
        k, mask = args
        active = s.assigned[k] | sparse(s, k)
        return not s.done[k] and bool(mask) and mask & active == mask
    if name == "prepare":
        k, = args
        return not s.done[k] and bool(s.assigned[k] | sparse(s, k)) and s.prepared[k] != token(s, k)
    if name == "publish":
        k, = args
        if s.done[k]: return True  # confirmed terminal identity: reply-loss retry is a no-op
        t = s.prepared[k]
        if t is None or not (t.native | t.sparse): return False
        if bug != "omit_root_binding" and t.root != root(s): return False
        if t.original != s.original[k]: return False
        if bug != "omit_history_fence" and t.history != s.current_history: return False
        if bug not in ("omit_ownership_fence", "omit_all_current_fences"):
            if t.gv != s.gv or t.native != s.assigned[k]: return False
        if bug not in ("omit_exception_fence", "omit_all_current_fences"):
            if t.xv != s.xv or t.sparse != sparse(s, k): return False
        return True
    if name == "raw_retire":
        # Structural authorization consumes only maintained aggregate metadata.
        return (s.phase == 1 and s.pending_count == 0
                and s.committed_count+s.excluded_count == s.count)
    if name == "derived_retire": return s.phase == 2
    if name == "proof_gc":
        k, = args
        return s.proof_origin[k] is not None and (native_needed(s, k) == 0 or bug == "early_proof_gc")
    if name == "expire_exception":
        i, = args
        return bool(s.excluded & s.exception_alive & s.exception_raw & (1 << i)) and s.owners[i] == 0 and s.override_status[i] == 2
    if name == "erase_exception":
        i, = args
        return bool(s.excluded & s.exception_alive & (1 << i)) and not s.exception_raw & (1 << i) and s.owners[i] == 0 and s.override_status[i] != 1
    raise AssertionError(op)


def reference_legal(s, op):
    name, *a = op
    if name == "raw_retire":
        return s.phase == 1 and all(s.excluded & (1 << i) or s.ref.status[i] == 2
                                    for i in range(s.count))
    if name == "claim":
        k, mask = a
        eligible=sum(1 << i for i in range(s.count) if not s.excluded & (1 << i)
                     and s.ref.status[i] == 1 and s.ref.assignment[i] == -1)
        return s.phase == 1 and not s.original[k] and bool(mask) and mask & eligible == mask
    if name == "publish" and not s.done[a[0]]:
        k, = a
        t=s.prepared[k]
        if t is None or not legal(s,op): return False
        owned=sum(1 << i for i in range(s.count) if s.ref.alive & (1 << i)
                  and s.ref.status[i] == 1 and s.ref.assignment[i] == k)
        return t.native == (owned & ~s.excluded) and t.sparse == (owned & s.excluded)
    return legal(s,op)


def ref_step(s, op):
    r = s.ref
    status, assignment, history, owners = list(r.status), list(r.assignment), list(r.history), list(r.owners)
    raw, alive = r.raw, r.alive
    name, *a = op
    if name == "admit":
        i = s.count; status[i] = 1; history[i] = (f"q{i}",); raw |= 1 << i; alive |= 1 << i
    elif name in ("hold", "release"):
        i, o = a; owners[i] = owners[i] | (1 << o) if name == "hold" else owners[i] & ~(1 << o)
    elif name == "claim":
        k, mask = a
        for i in bits(mask): assignment[i] = k
    elif name == "assign_exception": assignment[a[0]] = a[1]
    elif name == "supersede":
        old, new = a
        for i in bits(s.assigned[old]): assignment[i] = new
    elif name == "skip":
        for i in bits(a[1]): assignment[i] = -1
    elif name == "requeue":
        i, = a; status[i] = 1; assignment[i] = -1; history[i] += ("requeue",)
    elif name == "publish" and not s.done[a[0]]:
        k, = a
        # Independent eager rows identify current owners directly.
        for i in range(s.count):
            if assignment[i] == k and status[i] == 1:
                status[i] = 2; history[i] += (f"c{k}@h{s.current_history}",)
    elif name == "raw_retire":
        protected = sum(1 << i for i in range(s.count) if owners[i])
        raw &= s.excluded | protected
    elif name == "derived_retire": alive &= s.excluded
    elif name == "expire_exception":
        i, = a; raw &= ~(1 << i); history[i] += ("expired",)
    elif name == "erase_exception": alive &= ~(1 << a[0])
    return Ref(tuple(status), tuple(assignment), tuple(history), tuple(owners), raw, alive)


def normalize(s):
    # CAS versions are equality-only, never wrap, and old unequal values are
    # observationally equivalent. This quotient avoids unbounded counter growth.
    prepared = tuple(None if t is None else replace(t, gv=int(t.gv == s.gv), xv=int(t.xv == s.xv))
                     for t in s.prepared)
    return replace(s, gv=1, xv=1, prepared=prepared)


def materialize(s, i, bug=None):
    bit = 1 << i
    prior = observe(s, i)
    assert isinstance(prior, tuple)
    committed = any(x & bit for x in s.committed)
    pending = s.pending_count - (0 if committed else 1)
    if bug == "raw_prior" and committed: pending -= 1
    return replace(s, unclaimed=s.unclaimed & ~bit,
                   assigned=tuple(x & ~bit for x in s.assigned),
                   committed=tuple(x & ~bit for x in s.committed), excluded=s.excluded | bit,
                   pending_count=pending, committed_count=s.committed_count-int(committed),
                   excluded_count=s.excluded_count+1, gv=s.gv+1, xv=s.xv+1,
                   override_status=changed(s.override_status, i, prior[0]),
                   override_assignment=changed(s.override_assignment, i, prior[1]),
                   override_history=changed(s.override_history, i, prior[2]),
                   exception_raw=s.exception_raw | (bit if prior[3] and bug != "omit_raw_transfer" else 0),
                   exception_alive=s.exception_alive | bit)


def structural_step(s, op, bug=None):
    if not legal(s, op, bug): return None
    expected_accept = reference_legal(s, op)
    r = ref_step(s, op) if expected_accept else s.ref
    name, *a = op
    d = s
    if name == "admit":
        bit = 1 << s.count; d = replace(s, count=s.count+1, unclaimed=s.unclaimed | bit,
                                      pending_count=s.pending_count+1, gv=s.gv+1)
    elif name == "seal": d = replace(s, phase=1, sealed_count=s.count,
                                      sealed_root=admission_root(s.incarnation,s.count),gv=s.gv+1)
    elif name == "toggle": d = replace(s, admission_enabled=not s.admission_enabled)
    elif name == "restore": d = replace(s, current_history=1)
    elif name in ("hold", "release"):
        i, o = a
        value = s.owners[i] | (1 << o) if name == "hold" else s.owners[i] & ~(1 << o)
        if name == "release" and bug == "release_all_owners": value = 0
        d = replace(s, owners=changed(s.owners, i, value),
                    owner_seen=changed(s.owner_seen, i, s.owner_seen[i] | (1 << o)), xv=s.xv+1)
    elif name == "materialize": d = materialize(s, a[0], bug)
    elif name == "claim":
        k, mask = a; use = mask
        if bug == "minmax_claim": use = ((1 << (mask.bit_length()-min(bits(mask))))-1) << min(bits(mask))
        d = replace(s, original=changed(s.original, k, mask),
                    unclaimed=s.unclaimed & ~use, assigned=changed(s.assigned, k, use), gv=s.gv+1)
    elif name == "assign_exception":
        i, k = a; d = replace(s, original=changed(s.original,k,1 << i),
                             override_assignment=changed(s.override_assignment,i,k), xv=s.xv+1)
    elif name == "requeue":
        i, = a; d = replace(s, override_status=changed(s.override_status,i,1),
                           override_assignment=changed(s.override_assignment,i,-1),
                           override_history=changed(s.override_history,i,s.override_history[i]+("requeue",)),
                           requeued=s.requeued | (1 << i), xv=s.xv+1)
    elif name == "supersede":
        old, new = a; mask=s.assigned[old]
        assigned=changed(changed(s.assigned,old,0),new,mask)
        d=replace(s,assigned=assigned,original=changed(s.original,new,mask),gv=s.gv+1)
    elif name == "skip":
        k, mask = a; native=mask & s.assigned[k]
        d=replace(s,unclaimed=s.unclaimed | native,
                  assigned=changed(s.assigned,k,s.assigned[k] & ~mask),gv=s.gv+1)
        for i in bits(mask & s.excluded):
            d=replace(d,override_assignment=changed(d.override_assignment,i,-1),xv=d.xv+1)
        if bug == "skip_as_commit":
            d=replace(d,unclaimed=d.unclaimed & ~native,
                      committed=changed(d.committed,k,d.committed[k] | native),
                      pending_count=d.pending_count-native.bit_count(),
                      committed_count=d.committed_count+native.bit_count())
    elif name == "prepare": d=replace(s,prepared=changed(s.prepared,a[0],token(s,a[0])))
    elif name == "publish" and (not s.done[a[0]] or bug == "republish_terminal"):
        k, = a; t=s.prepared[k]
        d=replace(s,assigned=changed(s.assigned,k,s.assigned[k] & ~t.native),
                  committed=changed(s.committed,k,s.committed[k] | t.native),
                  pending_count=s.pending_count-t.native.bit_count(),
                  committed_count=s.committed_count+t.native.bit_count(),
                  done=changed(s.done,k,True),proof_origin=changed(s.proof_origin,k,s.current_history),
                  proof_root=changed(s.proof_root,k,root(s)),
                  proof_members=changed(s.proof_members,k,t.native | t.sparse),gv=s.gv+1)
        for i in bits(t.sparse):
            d=replace(d,override_status=changed(d.override_status,i,2),
                      override_assignment=changed(d.override_assignment,i,k),
                      override_history=changed(d.override_history,i,d.override_history[i]+(f"c{k}@h{s.current_history}",)),
                      xv=d.xv+1)
    elif name == "raw_retire":
        for i in range(s.count):
            if s.owners[i] and not d.excluded & (1 << i): d=materialize(d,i)
        d=replace(d,phase=2,gv=d.gv+1)
    elif name == "derived_retire": d=replace(s,phase=3,gv=s.gv+1)
    elif name == "proof_gc":
        k, = a; d=replace(s,proof_origin=changed(s.proof_origin,k,None),proof_root=changed(s.proof_root,k,None),proof_members=changed(s.proof_members,k,0))
    elif name == "expire_exception":
        i, = a; d=replace(s,exception_raw=s.exception_raw & ~(1 << i),
                         override_history=changed(s.override_history,i,s.override_history[i]+("expired",)),xv=s.xv+1)
    elif name == "erase_exception": d=replace(s,exception_alive=s.exception_alive & ~(1 << a[0]),xv=s.xv+1)
    d=normalize(replace(d,ref=r))
    check(d,bug)
    if not expected_accept: raise AssertionError("accepted operation forbidden by eager protocol")
    return d


def check(s, bug=None):
    member_mask=(1 << s.count)-1
    parts=(s.unclaimed,)+s.assigned+s.committed+(s.excluded,)
    union=0
    for part in parts:
        assert not union & part, "coverage overlap"
        union |= part
    assert union == member_mask, "coverage hole/foreign member"
    assert s.pending_count == (s.unclaimed | s.assigned[0] | s.assigned[1]).bit_count(), "pending counter mismatch"
    assert s.committed_count == (s.committed[0] | s.committed[1]).bit_count(), "committed counter mismatch"
    assert s.excluded_count == s.excluded.bit_count(), "excluded counter mismatch"
    assert s.pending_count+s.committed_count+s.excluded_count == s.count, "counter conservation"
    if s.phase:
        assert s.sealed_count == s.count, "late member changed authenticated seal"
        assert s.sealed_root == admission_root(s.incarnation,s.sealed_count), "seal identity/root changed"
    for i in range(s.count):
        assert observe(s,i,bug) == reference_observe(s.ref,i), ("effective row refinement",i,observe(s,i,bug),reference_observe(s.ref,i))


def operations(s):
    yield ("admit",); yield ("seal",); yield ("toggle",); yield ("restore",)
    for i in range(s.count):
        yield ("materialize",i); yield ("requeue",i)
        yield ("expire_exception",i); yield ("erase_exception",i)
        for o in range(2): yield ("hold",i,o); yield ("release",i,o)
        for k in range(2): yield ("assign_exception",i,k)
    for k in range(2):
        for mask in range(1,1 << s.count): yield ("claim",k,mask); yield ("skip",k,mask)
        yield ("supersede",k,1-k); yield ("prepare",k); yield ("publish",k); yield ("proof_gc",k)
    yield ("raw_retire",); yield ("derived_retire",)


def explore(maximum, depth, limit, start=None, label="open group"):
    start=initial(maximum) if start is None else start;check(start)
    queue=deque([(start,())]);seen={start};transitions=0;rejected=0;truncated=False
    depths={0:1};coverage={}
    while queue:
        s,path=queue.popleft()
        if len(path)==depth: continue
        for op in operations(s):
            d=structural_step(s,op)
            if d is None: rejected+=1;continue
            transitions+=1
            coverage[op[0]]=coverage.get(op[0],0)+1
            if d not in seen:
                if len(seen)>=limit: truncated=True;continue
                seen.add(d);queue.append((d,path+(op,)))
                depths[len(path)+1]=depths.get(len(path)+1,0)+1
    return {"label":label,"members_max":maximum,"initial_admissions":start.count,"depth":depth,"state_cap":limit,
            "states":len(seen),"accepted_transitions_checked":transitions,
            "rejected_attempts":rejected,"state_cap_truncated":truncated,
            "retained_states_by_depth":depths,"operation_coverage":coverage}


def trace(ops, maximum=2):
    s=initial(maximum)
    for op in ops:
        d=structural_step(s,op);assert d is not None,("invalid directed prefix",op)
        s=d
    return s


def negative(name, prefix, operation, bug, maximum=2):
    s=trace(prefix,maximum)
    try: structural_step(s,operation,bug)
    except AssertionError as e:
        return {"name":name,"prefix":prefix,"operation":operation,"bug":bug,"witness":str(e)}
    raise AssertionError(("negative control was not decisive",name))


def incarnation_splice():
    a=trace([("seal",),("claim",0,1),("prepare",0)])
    b=replace(initial(2),incarnation="admit-B")
    for op in [("seal",),("claim",0,1),("prepare",0)]: b=structural_step(b,op)
    # A real authenticated preparation from another admission incarnation,
    # with equal numeric IDs/version/history, is presented to the second world.
    b=replace(b,prepared=changed(b.prepared,0,a.prepared[0]))
    assert not legal(b,("publish",0))
    try: structural_step(b,("publish",0),"omit_root_binding")
    except AssertionError as e:
        return {"name":"authenticated admission incarnation is not a numeric ID",
                "kind":"paired-world authenticated-token splice", "bug":"omit_root_binding", "witness":str(e)}
    raise AssertionError("incarnation binding control was not decisive")


def main():
    # Deliberately small, CPU-only enumeration while cost fixtures run elsewhere.
    fully_committed=trace([("seal",),("claim",0,1),("prepare",0),("publish",0),
                           ("claim",1,2),("prepare",1),("publish",1)])
    explored=[explore(2,6,1800),explore(3,6,1200),
              explore(2,5,900,fully_committed,"committed-proof lifecycle")]
    sealed=[("seal",)]
    assigned=sealed+[("claim",0,1),("prepare",0)]
    committed=assigned+[("publish",0)]
    controls=[
      negative("current history is not a monotonic ID",assigned+[("restore",)],("publish",0),"omit_history_fence"),
      negative("committed proof survives supported restore",committed,("restore",),"rebind_committed_to_current_history"),
      negative("owned coverage cannot be stolen",assigned+[("supersede",0,1)],("publish",0),"omit_ownership_fence"),
      negative("sparse requeue invalidates prepared owner",sealed+[("claim",0,1),("materialize",0),("prepare",0),("requeue",0),("assign_exception",0,1)],("publish",0),"omit_exception_fence"),
      negative("materialization uses effective prior",committed+[("claim",1,2)],("materialize",0),"raw_prior"),
      negative("one owner release preserves another",[("hold",0,0),("hold",0,1)],("release",0,0),"release_all_owners"),
      negative("proof GC waits for derived dependents",committed,("proof_gc",0),"early_proof_gc"),
      negative("skip means retry, not commitment",sealed+[("claim",0,1)],("skip",0,1),"skip_as_commit"),
      negative("profile off cannot change persisted mode",committed,("toggle",),"read_process_flag"),
      negative("sealed admission is immutable",sealed,("admit",),"late_admission",3),
      negative("ordinal holes need exact coverage",[("admit",),("seal",),("materialize",1)],("claim",0,5),"minmax_claim",3),
      negative("excluded pending keeps independent raw reference",[],("materialize",0),"omit_raw_transfer"),
      negative("reply-loss retry does not double credit",committed,("publish",0),"republish_terminal"),
      incarnation_splice(),
    ]
    # Positive retirement/GC path with protected materialization and old-origin proof.
    positive=[("seal",),("claim",0,1),("prepare",0),("publish",0),("hold",0,0),
              ("hold",0,1),("restore",),("materialize",0),("release",0,0),
              ("claim",1,2),("prepare",1),("publish",1),("raw_retire",),
              ("derived_retire",),("proof_gc",0),("proof_gc",1)]
    final=trace(positive)
    assert observe(final,0)[4] == 2 and observe(final,0)[3]
    result={"scope":"bounded executable structural/eager refinement; no SQL/crypto/liveness/capacity proof",
            "explorations":explored,"negative_controls":controls,"positive_trace":positive,
            "positive_final_ordinary_owner_mask":observe(final,0)[4]}
    Path(__file__).with_name("results.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({"explorations":explored,"decisive_negatives":len(controls),"positive_trace_steps":len(positive)}))


if __name__ == "__main__": main()
