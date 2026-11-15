# Scoped native-reader foundation

This integration remains experimental and default off. Selecting
`experimental_scoped_native_reads` at platform startup installs native lifetime
tracking before Store initialization. PostgreSQL uses resource-scoped physical
collection; bbolt retains its conservative physical gate because its read
snapshots hold the database-wide memory-mapping lock. The currently qualified
throughput candidate and its active sustained run do not include this branch.

`python3 formal/scoped-native-readers/check.py --out NEW_DIRECTORY` explores a
finite two-resource/two-reader protocol with backup, retirement, cancellation,
collection and generation reuse. The retained reference checks 14,738 states
and 90,250 transitions. Removing late-pin refusal, waiting for existing pins,
or the backup barrier yields distinct counterexamples. Reachable progress
examples include unrelated readers entering during collection and unrelated
pins not prolonging it. Reachability is not a fairness or deadline proof.

Consumers (2026-11-14): `Store.View` starts a read that was refused a slot
retired under its snapshot over on a fresh snapshot, at most eight times,
instead of returning the refusal; a backup snapshot is never started over
and holds the global pin. The protocol and this model are unchanged: the
refusal is still what keeps a reader from taking a collected slot for an
empty one. See `docs/e11-http-evidence-groups.md`, "Resolved: a read that
meets a slot retired under its snapshot".

The Go primitive pins exact resource bindings. A collector closes its resource
before waiting without the writer; existing holders can finish, and a late first
pin expires explicitly. Completed generation fences remain after collection.
A bounded 4,096-entry fence history uses a watermark: once a detailed fence is
forgotten, old tickets fail on a new pin, while fresh snapshots and generations
proceed. Backup snapshots hold a global pin. Cancellation and failed effects
release closing state when no physical attempt occurred. Any possible physical
attempt installs a retirement fence before releasing closing, including an
unknown commit reply. Epoch exhaustion is checked before the effect.
Ten repeated race runs pass, including duplicate effects and fence eviction.
The extended finite reference covers 105 fence-eviction admission cases; this
is still a reference-level check rather than Go/SQL refinement.

The optional catalog context hook covers native point, batch, global, subset,
key-only, scan and bucket-list reads. A refused admission remains a sticky error,
including when the callback ignores it. PostgreSQL covers the optional combined
overlay API; bbolt has no such API. Full native catalog race suites pass:
bbolt 7.078 s and required PostgreSQL 25.763 s. Test development exposed three
harness errors (unsupported interface assertion, parent test handle in a subtest,
and a callback signature); their failed logs are retained. The corrected
conformance passes. These were not runtime safety findings.

The actual PostgreSQL lock check holds a point or global reader on one resource
while truncating an unrelated retired slot. Both cases pass. This demonstrates
those query shapes on eight provisioned slots; other plans and larger live sets
still require qualification. It does not establish bounded lock waits generally.

Integration obligations remain: create a ticket before the backend snapshot;
release it on every callback/retry/exit; pin every physical content read; retain
the global backup barrier; recheck current history, physical binding and lease
in the effect transaction; bound backend lock acquisition; propagate expiration
without false absence or silent callback replay; and test both backends through
Store APIs under races, restart, restore and deliberate guard removal. Shared
payload and remote-stream lifetimes remain separate safety obligations.

Neither the finite reference nor these tests prove Go/SQL refinement,
cryptography, physical durability, deadlines or sustained capacity.
## Integration and commit uncertainty

The owned backend admits EVERY View/Update through an installed scope factory,
including Store's raw internal paths. Installation is atomic, quiescent and
once-only. A ticket starts before the backend snapshot and may conservatively
span bounded transaction retries. Release follows commit/rollback, before Store
commit callbacks. Existing parent admission guards remain in force. Consistent
backups keep a global native pin.

The PostgreSQL effect path resolves the current retired native binding/history,
closes only that binding, and waits up to 250 ms for its existing readers without
holding the writer. Authorization and exact history/ID/slot/generation are checked
again inside the effect transaction. A two-second operation budget and 50 ms
PostgreSQL lock budget bound ordinary admission and lock waiting. Existing
ownership, protection, custody, replay and consumer guards remain unchanged.

Closing remains in force throughout the database attempt. Before reopening
admission, ANY possible physical attempt installs a sticky generation fence,
including when its commit reply was lost. Fresh metadata determines cleanup on
retry; fences are deduplicated. A missing native header still executes the
logical progress callback, and must remain absent inside that transaction.
An uncertain attempt is distinct from positively known no-effect contention.
It does not certify completion or permit silent callback replay.

General file GC waits for short native effects while ordinary traffic continues
before its exclusive phase. Waiting general GC takes precedence over new native
or archive effects. Pure native DB truncation and irreversibly retired remote
archive collection have independent resource lifetimes; backups and general
exclusive file GC still exclude native effects. This assumes maintenance
callbacks do not create new payload references.

Actual PostgreSQL fault tests execute TRUNCATE and then either lose the real
commit reply or force the transaction to roll back. Independent SQL verifies
zero versus one remaining row. Old late snapshots fail explicitly in both cases;
cleanup retry advances progress, including the already-missing-header case.
Removing possible-effect fence publication makes the same real tests fail.

Actual generic query plans exposed an additional backend constraint: a parameter
alone could lock unrelated partitions. The regression first fails with SQLSTATE
55P03. Known-binding queries now add a validated literal slot condition so
planning prunes unrelated partitions; the forced-generic regression passes.
Point, batch, overlay, key-only and scan paths retain admission coverage.

The finite reference additionally checks 105 bounded-fence-eviction admission
cases and both physical outcomes behind an ambiguous reply. It does not prove
Go/SQL refinement, backend fairness, physical durability, deadlines or capacity.
Broader races, restore/restart cases and empirical qualification remain required.

## Current verification disposition

The changed Store, native catalog, archive, retention and benchmark race suites
pass on both backends. The broader platform suite found an independent migration
planner defect: its source-version list stopped at 22, rejecting schema 26.
The separate compatibility fix accepts canonical supported versions through
`store.SchemaVersion`; the actual copy-migration/corruption test and full platform
race suite pass after that correction. The original failures remain recorded.

The first local scoped public-client smoke failed its unchanged 30 s drain limit
while full PostgreSQL suites ran concurrently. It retains pending encrypted
outboxes and its failure record. Most sampled writer waits were INSERT data-file
extension. This observation alone does not classify the failure as environmental.
The serial rerun, with the same workload and bounds, accounts for all 4,299
measured records, settles both complete producer prefixes, and leaves no pending
outbox records or delivery retries. HTTP/sensor receipt p95 still exceed their
targets locally (1,320.651/1,127.973 ms); escalation is 1,293.965 ms. It establishes
functional recovery, not performance acceptance. No scoped physical mode is
enabled in the live reserve-qualified or sustained candidate.
