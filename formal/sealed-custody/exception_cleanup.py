#!/usr/bin/env python3
"""Finite safety check for one sealed member, two independent protection owners.

Atomic transactions/authentic complete copies are assumptions. This is not a
whole-program, SQL, crypto, liveness, throughput or arbitrary-group proof.
"""
import dataclasses
import collections
import json
import pathlib

@dataclasses.dataclass(frozen=True)
class State:
    owners:int=1                 # owner0 starts metadata-only
    raw_owners:int=0
    native_raw:bool=True
    native_derived:bool=True
    detached:bool=False
    copy_raw:bool=False
    copy_derived:bool=False
    raw_expiries:int=0
    history:int=0
    due:bool=True
    prepared:tuple|None=None     # captured(history, owners, raw_owners)

    def raw(self):return self.copy_raw if self.detached else self.native_raw
    def derived(self):return self.copy_derived if self.detached else self.native_derived

def invariant(s):
    assert s.raw_owners & ~s.owners == 0,'raw owner without owner'
    assert not s.raw_owners or s.raw(),'successful raw owner lost readable bytes'
    assert not s.owners or s.derived(),'successful metadata owner lost projection/custody'
    assert s.raw_expiries<=1,'ordinary and base expiry double-counted one member'
    assert s.raw_expiries==int(not s.raw()),'expiry count does not equal one-member logical expiry'
    assert not s.copy_raw or s.copy_derived,'raw copy lost its required derived identity'


def actions(s,broken=None):
    put=lambda **kw:dataclasses.replace(s,**kw)
    # Acquire/release touches the same authoritative exception as preparation.
    # Raw admission cannot revive expired bytes. Each owner remains independent.
    for owner in (0,1):
        bit=1<<owner
        for raw in (False,True):
            if s.derived() and (not raw or s.raw()):
                yield f'acquire-{owner}-'+('raw' if raw else 'metadata'),put(owners=s.owners|bit,raw_owners=s.raw_owners|(bit if raw else 0))
        if s.owners&bit:
            yield f'release-{owner}',put(owners=s.owners&~bit,raw_owners=s.raw_owners&~bit)
    if not s.detached and s.native_raw and s.owners and s.due and s.prepared is None:
        yield 'prepare-snapshot',put(prepared=(s.history,s.owners,s.raw_owners))
    if s.prepared is not None:
        yield 'abort-preparation',put(prepared=None)
        # A restore fences outstanding work; imported committed copy facts keep
        # their meaning. Equality of current history is the modeled authority.
        if s.prepared[0]==s.history and (s.due or broken=='missing-current-period'):
            raw=s.prepared[2] if broken=='stale-preparation-owners' else s.raw_owners
            expires=not raw
            if expires and not s.due:
                raise AssertionError('preparation expired bytes after current period extended')
            yield 'commit-copy-and-optional-raw-expiry',put(detached=True,copy_derived=True,copy_raw=bool(raw),raw_expiries=s.raw_expiries+int(expires and broken!='omit-metadata-expiry-credit'),prepared=None)
    if s.history==0:
        yield 'restore-history',put(history=1)
    yield 'extend-current-period',put(due=False)
    yield 'period-becomes-due',put(due=True)
    if s.native_raw and s.due and (s.detached or not s.owners):
        delta=int(not s.detached or broken=='count-excluded-member-again')
        yield 'retire-native-raw',put(native_raw=False,raw_expiries=s.raw_expiries+delta,prepared=None)
    if s.native_derived and not s.native_raw and (s.detached or not s.owners):
        yield 'retire-native-derived',put(native_derived=False,prepared=None)
    if s.detached and s.copy_raw and not s.raw_owners and s.due:
        yield 'ordinary-raw-cleanup',put(copy_raw=False,raw_expiries=s.raw_expiries+1)
    unprotected=not s.raw_owners if broken=='ignore-metadata-owner-in-cleanup' else not s.owners
    if s.detached and s.copy_derived and not s.copy_raw and unprotected:
        yield 'ordinary-derived-and-metadata-cleanup',put(copy_derived=False)


def explore(broken=None):
    start=State();q=collections.deque([start]);seen={start:[]};edges=0
    while q:
        s=q.popleft();trace=seen[s]
        try:
            for action,n in actions(s,broken):
                edges+=1
                try:invariant(n)
                except AssertionError as e:
                    return {'holds':False,'states':len(seen),'checked_transitions':edges,'failure':str(e),'trace':trace+[action],'state':dataclasses.asdict(n)}
                if n not in seen:
                    seen[n]=trace+[action];q.append(n)
        except AssertionError as e:
            return {'holds':False,'states':len(seen),'checked_transitions':edges,'failure':str(e),'trace':trace+['commit-copy-and-optional-raw-expiry'],'state':dataclasses.asdict(s)}
    return {'holds':True,'states':len(seen),'checked_transitions':edges,'fully_explored':True,'truncated':False}


def run():
    result={'scope':'Finite one-member/two-owner cleanup protocol; not a whole-program, database, cryptographic, liveness or capacity proof. Atomic SQL transactions and authenticated complete copies assumed. Callback owner mutations are modeled only between preparation snapshot and commit, not a separate post-copy authorization phase. Late metadata-only extraction after native raw retirement is absent; derived time eligibility is abstracted. These require independent runtime tests. Exact expiry count means one member logically raw-expired, not physical reclamation.','correct':explore(),'negative_controls':{}}
    assert result['correct']['holds']
    for broken in ('stale-preparation-owners','ignore-metadata-owner-in-cleanup','count-excluded-member-again','missing-current-period','omit-metadata-expiry-credit'):
        negative=explore(broken);assert not negative['holds'],broken;result['negative_controls'][broken]=negative
    return result

if __name__=='__main__':
    path=pathlib.Path(__file__).with_name('exception-cleanup-results.json');result=run();path.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True,indent=2))
