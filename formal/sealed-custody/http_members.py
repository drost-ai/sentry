#!/usr/bin/env python3
"""Finite reference model of one sealed HTTP evidence group, not a source proof.

Three exchanges in one closed, sealed, fully archived group. Announcements
are paged two at a time. Exchanges 0 and 1 share one match handle; exchange 2
has none. Two hold owners, one citation and one action exist. Every step is
one atomic single-writer transaction, so a crash or restart between any two
steps is just "no step": the model has no torn states by assumption.

Explored: holds and releases by two owners, a citation (provenance only), the
raw gate with copy-out of held exchanges, paged raw expiry announcements, the
derived gate, the end of the history horizon, handle adoption by an action at
any point, and the ordinary expiry of a released copy.

Assumed, not shown: sealed membership and coverage are authentic and exact
(model.py), archive custody is complete before the raw gate, the database
transaction is atomic, clocks only move forward. No fairness, deadline,
capacity or cost property is claimed. The runtime mapping below names the
code each step abstracts; the mapping is a reading aid, not a refinement
proof.
"""
from collections import deque
from dataclasses import dataclass, replace
import json
from pathlib import Path

N = 3
PAGE = 2
HANDLE = (True, True, False)  # which exchanges carry the shared handle

# stage of an exchange's copy (the ordinary record a held exchange becomes)
NO_COPY, COPY_LIVE, COPY_RAW_EXPIRED, COPY_DERIVED_EXPIRED, COPY_GONE = range(5)

RUNTIME = {
    'hold / release': 'store.ProtectGroupEvidence(raw=true), store.ReleaseProtectedEvidence',
    'cite': 'store.ProtectGroupEvidence(raw=false) for incident, action, assessment owners (provenance only)',
    'raw gate': 'group raw retirement with copyHTTPException for held exchanges',
    'announce page': 'appendHTTPRawExpiryEvents (cursor EvidenceGroup.RawExpiryEvents)',
    'derived gate': 'group derived retirement with writeHTTPProvenance; tombstones stay in their own slot',
    'history horizon': 'RetireGroupHistory and CollectHTTPGroupTombstones',
    'adopt': 'features.SetHandleOwner inside the action transaction',
    'copy expiry': 'ordinary retention of the detached record',
}


@dataclass(frozen=True)
class State:
    owners: tuple = (0, 0, 0)       # bit 0/1: hold owner A/B currently holds
    held_ever: tuple = (0, 0, 0)    # owners that held at some time (for double release)
    cited: tuple = (False,) * N
    raw_due: bool = False
    derived_due: bool = False
    history_due: bool = False
    raw_retired: bool = False
    cursor: int = 0                 # ordinals announced or skipped so far
    derived_retired: bool = False
    history_retired: bool = False
    copy: tuple = (NO_COPY,) * N
    events: tuple = (0,) * N        # raw expiry announcements seen for the exchange
    provenance: tuple = (False,) * N
    budget: int = 0                 # protected records charged; one charge and one refund per protected period
    adopted: bool = False           # the action owns the handle in the ordinary dictionary
    adopt_refused: bool = False     # an adoption was attempted and cleanly refused
    worst: tuple = (0,) * N         # furthest answer each exchange has given (monotone)


def answer(s, i):
    """What a reader is told about exchange i: 0 live, 1 raw expired, 2 gone (410), 3 unknown (404)."""
    c = s.copy[i]
    if c == COPY_LIVE:
        return 0
    if c == COPY_RAW_EXPIRED:
        return 1
    if c == COPY_DERIVED_EXPIRED:
        return 2
    if c == COPY_GONE:
        return 3
    if not s.raw_retired:
        return 0
    if not s.derived_retired:
        return 1
    return 3 if s.history_retired else 2


def handle_holders(s):
    """Exchanges whose features, and so whose handle rows, are readable now."""
    out = []
    for i in range(N):
        if not HANDLE[i]:
            continue
        if s.copy[i] in (COPY_LIVE, COPY_RAW_EXPIRED) or s.copy[i] == NO_COPY and not s.derived_retired:
            out.append(i)
    return out


def resolvable(s):
    return s.adopted or bool(handle_holders(s))


def invariant(s):
    for i in range(N):
        a = answer(s, i)
        if a < s.worst[i]:
            return 'an exchange answered as more available than it had before'
        if a == 3 and not s.history_due:
            return 'an exchange became unknown before the history horizon'
        if s.owners[i] and a != 0:
            return 'a held exchange is not fully readable'
        if s.events[i] > 1:
            return 'an exchange announced its raw expiry twice'
        if a >= 1 and s.copy[i] == NO_COPY and s.raw_retired and s.cursor == N and s.events[i] != 1:
            return 'a retired exchange has no raw expiry announcement after the cursor completed'
        if s.copy[i] in (COPY_RAW_EXPIRED, COPY_DERIVED_EXPIRED, COPY_GONE) and s.events[i] != 1:
            return 'an expired copy did not announce exactly once'
        if s.copy[i] == COPY_LIVE and s.events[i] != 0:
            return 'a live copy carries a raw expiry announcement'
        if s.provenance[i] and not (s.cited[i] and (s.derived_retired or s.copy[i] >= COPY_DERIVED_EXPIRED)):
            return 'a provenance row exists without a citation of expired evidence'
        if s.cited[i] and answer(s, i) >= 2 and not s.provenance[i]:
            return 'cited evidence expired without its provenance row'
    if s.derived_retired and s.cursor != N:
        return 'derived data retired before every raw expiry was announced'
    if s.derived_retired and not s.raw_retired or s.history_retired and not s.derived_retired:
        return 'retirement stages out of order'
    if s.budget != sum(1 for o in s.owners if o):
        return 'protection budget differs from the records that have an owner'
    return None


def step_worst(s):
    return replace(s, worst=tuple(max(s.worst[i], answer(s, i)) for i in range(N)))


def put(t, i, v):
    t = list(t)
    t[i] = v
    return tuple(t)


def transitions(s, broken=''):
    # time only moves forward
    if not s.raw_due:
        yield 'raw period ends', replace(s, raw_due=True)
    elif not s.derived_due:
        yield 'derived period ends', replace(s, derived_due=True)
    elif not s.history_due and s.derived_retired:
        yield 'history horizon ends', replace(s, history_due=True)

    for i in range(N):
        for bit in (1, 2):
            if not s.owners[i] & bit:
                # A hold needs readable raw content: the group's before the raw
                # gate, or a live copy's.
                ok = s.copy[i] == COPY_LIVE or s.copy[i] == NO_COPY and not s.raw_retired
                if ok and not s.held_ever[i] & bit:
                    first = s.owners[i] == 0
                    yield f'hold {i} by {bit}', replace(s, owners=put(s.owners, i, s.owners[i] | bit), held_ever=put(s.held_ever, i, s.held_ever[i] | bit), budget=s.budget + (1 if first else 0))
            else:
                last = s.owners[i] == bit
                refund = 1 if last or broken == 'refund_each_release' else 0
                yield f'release {i} by {bit}', replace(s, owners=put(s.owners, i, s.owners[i] & ~bit), budget=s.budget - refund)
            if s.held_ever[i] & bit and not s.owners[i] & bit:
                # a repeated release changes nothing
                yield f'repeat release {i} by {bit}', s
        if not s.cited[i] and answer(s, i) <= 1:
            yield f'cite {i}', replace(s, cited=put(s.cited, i, True))

    if s.raw_due and not s.raw_retired:
        copy = tuple(COPY_LIVE if s.owners[i] else NO_COPY for i in range(N))
        yield 'raw gate', replace(s, raw_retired=True, copy=copy)
    if s.raw_retired and not s.derived_retired and s.cursor < N:
        events, cursor = list(s.events), s.cursor
        for i in range(cursor, min(N, cursor + PAGE)):
            copied = s.copy[i] != NO_COPY
            if not copied or broken == 'announce_copied':
                events[i] += 1
            cursor = i + 1
        if broken == 'cursor_not_saved':
            cursor = s.cursor if s.cursor == 0 else cursor
        yield 'announce page', replace(s, events=tuple(events), cursor=cursor)
    gate = s.cursor == N or broken == 'derived_before_announcements'
    if s.raw_retired and s.derived_due and not s.derived_retired and gate:
        prov = tuple(s.provenance[i] or (s.cited[i] and s.copy[i] == NO_COPY and broken != 'no_provenance') for i in range(N))
        t = replace(s, derived_retired=True, provenance=prov)
        if broken == 'tombstones_with_derived':
            t = replace(t, history_retired=True)
        yield 'derived gate', t
    if s.derived_retired and s.history_due and not s.history_retired:
        yield 'history gate', replace(s, history_retired=True)

    for i in range(N):
        # ordinary expiry of a copy nobody holds any more
        if s.owners[i]:
            continue
        if s.copy[i] == COPY_LIVE:
            yield f'copy {i} raw expiry', replace(s, copy=put(s.copy, i, COPY_RAW_EXPIRED), events=put(s.events, i, s.events[i] + 1))
        elif s.copy[i] == COPY_RAW_EXPIRED and s.derived_due:
            yield f'copy {i} derived expiry', replace(s, copy=put(s.copy, i, COPY_DERIVED_EXPIRED), provenance=put(s.provenance, i, s.provenance[i] or s.cited[i]))
        elif s.copy[i] == COPY_DERIVED_EXPIRED and s.history_due:
            yield f'copy {i} tombstone ends', replace(s, copy=put(s.copy, i, COPY_GONE))

    if not s.adopted:
        if handle_holders(s):
            yield 'adopt handle', replace(s, adopted=True if broken != 'adopt_without_copy' else False, adopt_refused=False)
        else:
            yield 'adoption refused', replace(s, adopt_refused=True)


def explore(broken=''):
    start = step_worst(State())
    seen = {start: None}
    queue = deque([start])
    edges = 0
    reached = {'copy_survives_collection': False, 'adopted_after_all_gone': False, 'refused_after_expiry': False, 'two_owners': False,
               'paged_announcement': False, 'released_copy_gone': False, 'cited_provenance': False, 'adopt_between_gates': False}
    while queue:
        s = queue.popleft()
        reason = invariant(s)
        if reason:
            trace = []
            cur = s
            while seen[cur] is not None:
                cur, label = seen[cur]
                trace.append(label)
            return {'status': 'COUNTEREXAMPLE', 'variant': broken, 'reason': reason, 'trace': trace[::-1], 'states': len(seen), 'edges': edges}
        reached['copy_survives_collection'] |= s.history_retired and COPY_LIVE in s.copy
        reached['adopted_after_all_gone'] |= s.adopted and not handle_holders(s) and s.history_retired
        reached['refused_after_expiry'] |= s.adopt_refused and not s.adopted
        reached['two_owners'] |= 3 in s.owners
        reached['paged_announcement'] |= s.raw_retired and 0 < s.cursor < N
        reached['released_copy_gone'] |= COPY_GONE in s.copy
        reached['cited_provenance'] |= any(s.provenance)
        reached['adopt_between_gates'] |= s.adopted and s.raw_retired and not s.derived_retired
        for label, t in transitions(s, broken):
            edges += 1
            t = step_worst(t)
            # An action that once adopted the handle can verify it forever;
            # an adoption attempt either takes effect completely or not at all.
            if label == 'adopt handle' and not t.adopted:
                trace = [label]
                cur = s
                while seen[cur] is not None:
                    cur, l = seen[cur]
                    trace.append(l)
                return {'status': 'COUNTEREXAMPLE', 'variant': broken, 'reason': 'an accepted adoption left the action without its handle', 'trace': trace[::-1], 'states': len(seen), 'edges': edges}
            if s.adopted and not resolvable(t):
                return {'status': 'COUNTEREXAMPLE', 'variant': broken, 'reason': 'an adopted handle stopped resolving', 'trace': [label], 'states': len(seen), 'edges': edges}
            if t not in seen:
                seen[t] = (s, label)
                queue.append(t)
    return {'status': 'EXHAUSTED', 'variant': broken, 'states': len(seen), 'edges': edges, **reached}


VARIANTS = ['announce_copied', 'derived_before_announcements', 'refund_each_release', 'no_provenance', 'tombstones_with_derived', 'adopt_without_copy']

if __name__ == '__main__':
    result = {'scope': __doc__, 'members': N, 'announcement_page': PAGE, 'runtime_mapping': RUNTIME, 'correct': explore(), 'broken': [explore(v) for v in VARIANTS]}
    ok = result['correct']['status'] == 'EXHAUSTED' and all(v for k, v in result['correct'].items() if k not in ('status', 'variant', 'states', 'edges')) and all(b['status'] == 'COUNTEREXAMPLE' for b in result['broken'])
    result['all_witnesses_reached_and_all_controls_failed'] = ok
    Path(__file__).with_name('http-members-results.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'correct': result['correct'], 'controls': [(b['variant'], b['status'], b.get('reason')) for b in result['broken']], 'ok': ok}, indent=1))
    raise SystemExit(0 if ok else 1)
