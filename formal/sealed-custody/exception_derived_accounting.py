#!/usr/bin/env python3
"""Extend the historical finite cleanup model with exact derived-expiry credit.

This models one member and two owners, assuming atomic transactions and complete
authenticated copies. It proves neither SQL implementation nor progress/time.
The original raw model/results remain unchanged.
"""
import collections,dataclasses,json,pathlib
import exception_cleanup as raw

@dataclasses.dataclass(frozen=True)
class State(raw.State):
    derived_expiries:int=0

def invariant(s):
    raw.invariant(s)
    assert s.derived_expiries<=1,'native and ordinary derived expiry counted the same member twice'
    assert s.derived_expiries==int(not s.derived()),'derived credit differs from actual one-member logical expiry'

def actions(s,broken=None):
    for name,n in raw.actions(s):
        delta=0
        if name=='retire-native-derived':
            delta=int(not s.detached)
            if broken=='count-active-owners-instead-of-exclusion':delta=int(not s.owners)
        if name=='ordinary-derived-and-metadata-cleanup':delta=int(broken!='omit-ordinary-derived-credit')
        yield name,dataclasses.replace(n,derived_expiries=s.derived_expiries+delta)

def explore(broken=None):
    q=collections.deque([State()]);seen={State():[]};edges=0
    while q:
        s=q.popleft()
        for name,n in actions(s,broken):
            edges+=1;trace=seen[s]+[name]
            try:invariant(n)
            except AssertionError as e:
                return {'holds':False,'states':len(seen),'checked_transitions':edges,'failure':str(e),'trace':trace,'state':dataclasses.asdict(n)}
            if n not in seen:seen[n]=trace;q.append(n)
    return {'holds':True,'fully_explored':True,'truncated':False,'states':len(seen),'checked_transitions':edges}

def run():
    result={'scope':__doc__,'correct':explore(),'negative_controls':{}}
    assert result['correct']['holds']
    for broken in ('count-active-owners-instead-of-exclusion','omit-ordinary-derived-credit'):
        n=explore(broken);assert not n['holds'];result['negative_controls'][broken]=n
    return result
if __name__=='__main__':
    result=run();pathlib.Path(__file__).with_name('exception-derived-accounting-results.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps(result['correct']))
