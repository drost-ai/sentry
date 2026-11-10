#!/usr/bin/env python3
"""Finite assignment/proof-lifetime abstraction, not a source or SQL proof.

Three exact members, two immutable grants, authentic legacy images and atomic
state changes. Dirty proof writes abstract the runtime overlay before its
preparation commit. Authentication, exact copies, DB atomicity and ownership
are assumptions. No scheduling fairness, deadlines or capacity are proved.
"""
from collections import deque
from dataclasses import dataclass, replace
import json
from pathlib import Path


@dataclass(frozen=True)
class State:
    members: tuple = (-1, -1, -1)  # -1 unclaimed,-2 excluded,0/1 claimed,2/3 committed
    assignments: tuple = (0, 0)  # unused,pending,committed,cancelled
    unfinished: int | None = 0
    dirty: bool = False
    raw: bool = False
    derived: bool = False


def expected(s):
    return s.assignments.count(1)


def invariant(s):
    if s.unfinished is not None and s.unfinished != expected(s):
        return 'counter differs from exact unfinished assignments'
    if s.derived and expected(s):
        return 'derived proof discarded while an assignment remains unfinished'
    if s.derived and s.dirty:
        return 'pending proof overlay targets retired physical storage'
    if s.derived and not s.raw:
        return 'derived retirement precedes raw retirement'
    for i in (0, 1):
        if i in s.members and s.assignments[i] != 1:
            return 'live claim belongs to a terminal assignment'
        if i+2 in s.members and s.assignments[i] != 2:
            return 'committed membership lacks a committed assignment'
    return None


def transitions(s, broken=''):
    if s.derived:
        return
    if s.unfinished is None:
        n = 0 if broken == 'legacy_nil_zero' else expected(s)
        yield 'convert authentic legacy image', replace(s, unfinished=n, dirty=True)
        return
    if s.dirty:
        yield 'commit bounded proof preparation', replace(s, dirty=False)
    else:
        yield 'load equivalent authentic old-format image', replace(s, unfinished=None)
    if not s.raw:
        free = [i for i,v in enumerate(s.members) if v == -1]
        for owner in (0, 1):
            if s.assignments[owner] != 0:
                continue
            for mask in range(1, 1 << len(free)):
                m = list(s.members)
                for bit,pos in enumerate(free):
                    if mask & 1 << bit:
                        m[pos] = owner
                a = list(s.assignments); a[owner] = 1
                yield f'claim {owner}/{mask}', replace(s, members=tuple(m), assignments=tuple(a), unfinished=s.unfinished+1, dirty=True)
    for pos,value in enumerate(s.members):
        if value == -2:
            continue
        m=list(s.members);m[pos]=-2
        n=s.unfinished - (1 if broken=='materialize_decrements' and value in (0,1) else 0)
        yield f'exact sparse transfer {pos}', replace(s,members=tuple(m),unfinished=n,dirty=True)
    for owner,status in enumerate(s.assignments):
        if status == 1:
            a=list(s.assignments);a[owner]=3
            m=tuple(-1 if v==owner else v for v in s.members)
            yield f'cancel {owner}',replace(s,members=m,assignments=tuple(a),unfinished=s.unfinished-1,dirty=True)
            if not s.raw and owner in s.members:
                a[owner]=2;m=tuple(owner+2 if v==owner else v for v in s.members)
                yield f'publish {owner}',replace(s,members=m,assignments=tuple(a),unfinished=s.unfinished-1,dirty=True)
        elif status == 3 and broken == 'retry_decrements':
            yield f'bad cancel replay {owner}',replace(s,unfinished=s.unfinished-1,dirty=True)
    complete=all(v in (-2,2,3) for v in s.members)
    if complete and not s.raw:
        yield 'raw retirement with common event tail',replace(s,raw=True)
    counter_ok = s.unfinished == 0
    if broken == 'active_only_gc':
        counter_ok = all(v not in (0,1) for v in s.members)
    if s.raw and counter_ok and (not s.dirty or broken=='dirty_slot_drop'):
        yield 'derived retirement',replace(s,derived=True)


def explore(broken=''):
    start=State();seen={start};queue=deque([(start,[])])
    edges=0;all_sparse_pending=False;raw_pending=False;retired=False
    while queue:
        s,path=queue.popleft()
        failure=invariant(s)
        if failure:
            return dict(status='COUNTEREXAMPLE',variant=broken,reason=failure,trace=path,states=len(seen),edges=edges)
        all_sparse_pending |= all(v==-2 for v in s.members) and expected(s)>0
        raw_pending |= s.raw and expected(s)>0
        retired |= s.derived
        for action,n in transitions(s,broken):
            edges+=1
            if n not in seen:
                seen.add(n);queue.append((n,path+[action]))
    return dict(status='EXHAUSTED',variant=broken,states=len(seen),edges=edges,all_sparse_pending_reached=all_sparse_pending,raw_retired_pending_reached=raw_pending,derived_retirement_reached=retired)


def main():
    correct=explore()
    assert correct['status']=='EXHAUSTED' and all(correct[k] for k in ('all_sparse_pending_reached','raw_retired_pending_reached','derived_retirement_reached'))
    broken=[explore(v) for v in ('materialize_decrements','active_only_gc','retry_decrements','legacy_nil_zero','dirty_slot_drop')]
    assert all(v['status']=='COUNTEREXAMPLE' for v in broken)
    out=dict(scope=__doc__,correct=correct,broken=broken,limits='Finite abstraction only. Dirty changes are assumed atomic and authenticated; source aliasing, actual SQL isolation/overlay flush, restore fencing, cryptography, worker progress and throughput require separate evidence.')
    Path(__file__).with_name('unfinished-assignments-results.json').write_text(json.dumps(out,indent=2)+'\n')
    print(json.dumps(correct))


if __name__=='__main__':main()
