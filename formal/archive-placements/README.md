# Archive placement lookup refinement

The cache stores group identifiers learned from positive published record
reads, not row values or absence. Every use reads the current ordinary override
first, then the preferred native group. All missing, retired, stale or invalid
preferences fall back to the ordinary global lookup. The current read snapshot
and Store overlay still determine the value.

The general case argument is: an ordinary value wins in both paths, including
an empty value; otherwise a positive preferred native result is the global
result under native-key uniqueness; otherwise the algorithm calls the global
path. The implementation keeps global collision/duplicate checks on admission
and public opaque-ID lookup. It does not establish that invariant merely by
having a cache. Privileged raw catalog mutation is outside this argument.

`python3 formal/archive-placements/check.py --out NEW_DIRECTORY` checks 84
finite current-state cases, three broken algorithms and an explicit witness
that uniqueness is necessary. History binding is conservative; the equivalence
argument already permits arbitrary stale hints because it never caches a miss.
Go tests separately check history rejection, wrong/missing hints, exact bytes,
protected legacy overrides and cache removal after real archive commitment.

This is a reference refinement and a manual case argument, not a machine-checked
Go/SQL, storage-engine, liveness or deadline theorem. Temporal ownership,
publication, retention and restore assumptions are covered by the separate
group/physical models and backend integration tests.
