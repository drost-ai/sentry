# Mature retirement reserve assurance

The fixture first builds mature history under ordinary retention, then pauses
retention through its public policy API for a declared 60-second seed phase.
Input, archive, journal maintenance, authority and all resource guards continue.
The public resume plan/apply happens after T0. Initial ready raw and derived debt
are proved separately from bounded group metadata under the intended periods.
Any group with exceptions is conservatively excluded from proved-ready seed.
Raw due inventory counts all group members, so derived-only protection cannot
hide raw-expirable debt.

An earlier prototype tried to deduct pending native members from asynchronous
end censuses. Independent controls proved that post-T1 collection could improve
its apparent result. That approach is withdrawn. Final censuses are diagnostics.

The revised measurement uses confirmed whole-operation spans. Only a positively
committed logical transaction or an actual committed native single-group drop
can notify. No-ops, rollback, ambiguous replies and unconfirmed retries get no
credit. Physical callbacks run after resource and lifecycle gates release. They
retain only captured metadata and cannot access Store resources.

Conditional interval lemma: if an actual effect occurs between operation entry
and observed completion, and entry>=T0 and completion<plannedT1<=actualT1, that
effect occurred inside the measured window. This proves containment under the
clock, backend-confirmation, counter and metadata assumptions; it does not prove
the Go/SQL implementation, clocks or storage correctness universally.

A bounded synchronized recorder rejects malformed, duplicate or excess events.
One immutable capture produces both the persisted ledger and assessed totals.
Integer monotonic offsets preserve the selection rule through JSON. Logical
all-record and native sensor-member populations have separate denominators.
Native member drops are not global erasure or PostgreSQL vacuum/WAL reclamation.
Sustained storage, index, journal, aged state and recovery remain separate gates.

Both-backend critical observer races and decisive broken controls pass/fail as
intended. Full affected suites are recorded separately when terminal. The whole
mature fixture is not host-qualified; no 20% reserve or epic acceptance follows.

Final local gates pass: full bbolt storage/retention/archive/Q01 race suites
276.929/429.727/160.118/138.108 seconds; PostgreSQL suites
657.560/639.460/366.920/210.995 seconds. Vet passes. Adopted independent panic,
retry, lifecycle and immutable-ledger probes pass on both backends; the actual
two-source readiness oracle also passes. These are local correctness/measurement
gates. The mature reserve workload itself remains unrun on the host.
