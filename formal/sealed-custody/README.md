# Sealed structural custody: bounded executable reference model

This is independent design/testing evidence for SCG-03 (#1339), feeding mode/schema (#1340) and exact membership (#1341). It implements no runtime code. It is not SQL, cryptographic, backup-format, deadline, liveness or capacity verification. No database/host work was performed. `python3 model.py` runs the small CPU-only exploration and writes `results.json`.

## Concrete protocol choice

Use the existing evidence-record point lookup as ID→(Group, AdmissionNonce, Ordinal). Add an immutable ordinal and versioned admission-time observation to that existing row, rather than a new locator row. `LocalDurableAt` may be reused as the **new mode's** transaction-observation QueuedAt policy; it is not claimed equal to the old extender's later clock read. The model labels these admission observations q0/q1/q2 and does not model real clocks.

Persist the group mode/class and random authenticated admission incarnation at creation. The model's seal stores an authenticated commitment to mode, logical catalog/group identity, admission incarnation, target/class and the exact ordinal→opaque-ID sequence. IDs deliberately differ from ordinals. Real commitments must additionally bind immutable record digest/scope/admission facts and canonical encoding. The small tuple in this model stands for a preverified stored root, not a production cryptographic algorithm or a publication-time member scan.

Old/structural mode selection is a stored-format rule. Profile disable only stops new admissions; it does not reinterpret existing groups. The executable explores the structural mode and profile toggle. Mixed old modes and required-row error handling remain runtime test obligations, not secretly modelled properties.

## Partition and counters before coding

For sealed membership M, store exact ordinal coverage for:

`U ⊎ A0 ⊎ A1 ⊎ C0 ⊎ C1 ⊎ X = M`

U is unclaimed, Ak is exclusively claimed by segment k, Ck is committed to k, and X is fully materialized/excluded from the dense base. Every pair is disjoint. Maintain:

- `pending = |U ∪ A0 ∪ A1|`
- `committed = |C0 ∪ C1|`
- `excluded = |X|`
- `pending + committed + excluded = Count`

The executable uses bitsets as a lossless exact-set representation. A production range encoding must preserve those sets and authenticate them against the sealed root. Producer sequence bounds, ID min/max, interval length or count alone cannot stand in for membership.

Transitions:

| Transition | Exact coverage and reference effect |
|---|---|
| Admit before seal | Allocate the next ordinal atomically; add it to U; increment Count/pending; initialize reference queued history |
| Seal | Freeze Count and stored exact member root; reject all later joins |
| Claim | Move an exact subset U→Ak; retain an immutable original grant; change aggregate ownership version |
| Prepare | Authenticate an immutable publication-version member set from current Ak plus current sparse assignments, tied to root, claim grant, aggregate/exception versions and current history |
| Skip/retry | Return exact native bits Ak→U and clear selected sparse assignments; change versions; do not credit commit/exclusion |
| Supersede | Transfer current exclusive ownership to another claim; invalidate old prepared state |
| Materialize | Resolve effective prior first; move its one bit from U/A/C to X; transfer counts and raw reference; write a detached ordinary DTO/history; preserve effective status/assignment; change aggregate and exception versions |
| Sparse requeue/assignment | Change only current ordinary state/assignment/history and exception version; X remains X |
| Publish | Under current root/history/ownership/exception fences, move authenticated Ak→Ck by set/count operations and update only current sparse rows; install committed proof/header atomically |
| Raw retire | Require aggregate pending=0 and committed+excluded=Count, with exact partition invariant; atomically materialize raw-protected native members and keep independent exception references |
| Derived retire | Remove base derived dependents; materialized ordinary rows remain independent |
| Proof GC | Drop membership/history proof only after no base derived lookup needs it; retain terminal header identity for idempotence and detached sparse rows |

Skipping or materializing invalidates the prepared publication version; it never edits or re-signs an already prepared immutable version. A rebuilt version must verify a matching object/manifest for its exact active set. Physical object membership, applied native custody and sparse exceptions are distinct facts. Runtime must either rebuild/revalidate or terminalize a superseded segment; this model abstracts their external IO as already verified before prepare.

## Why publication has no base member reads

Structural publication authorization reads group/claim aggregate metadata, the immutable root, versions and exact native coverage descriptors, plus the sparse exception map. It applies a prepared native mask/count and visits only prepared sparse rows. It never looks up the eager reference rows or base member status one by one. The eager oracle separately scans explicit per-member ownership/status to decide the expected effect.

That is O(groups + exceptions) current-state checking, assuming every permitted post-seal record-value change is forbidden or invalidates the relevant root/version. Frame serialization and authenticated exact IDs remain O(members) prepared data work. This model has one group; extending across groups still requires one atomic SQL transaction and all-group checks. It does not prove a particular database implementation has this access pattern.

Protection owners are two distinct raw owners per member, each acquired/released once. Their set is authoritative. Release A cannot remove B. Raw-retirement materialization copies the effective prior and retained raw reference before original storage becomes unavailable. Pending sparse exceptions may outlive raw retirement only because their independent raw reference remains valid. Metadata-only owners, deadlines and preservation job processing are outside this bounded model.

## Current history versus retained proof identity

Current history is h0 or h1. Restore preserves the imported group's authenticated admission incarnation/root and committed proof origin, but changes current history. Off-writer preparations from h0 cannot publish into h1 even if numeric IDs and CAS versions are reused. Existing committed proof from h0 still resolves in supported h1 import because it belongs to the retained admission identity. No O(N) proof re-signing is assumed.

Each committed proof also retains its exact immutable publication-member set. Later materialization may shrink current dense coverage, but cannot change that old proof's member set. A native point read requires both the retained authenticated group root and inclusion in this committed proof; the current C mask alone is not a membership proof.

An additional paired-world negative presents an authentic preparation from admission A to admission B with the same numeric group/claim/version/history fields. Root/incarnation binding rejects it. This is an authenticated-token splice test, separate from the normal reachable transition graph. It does not claim full forked-catalog import correctness.

Sparse materialization is fully detached in this model: its status, assignment and complete prior history are stored as ordinary data. If runtime instead retains links from sparse rows, those links must be counted as proof-GC dependencies; that design is not covered here.

## Reference and exploration evidence

`Ref` holds explicit eager per-member status, current assignment, history, raw/derived liveness and both owners. `observe` resolves the structural representation with ordinary precedence. Every accepted transition checks exact partition/counter conservation and structural/eager point-observation equality. Claim/publication and raw-retirement reference eligibility use explicit eager rows rather than trusting dense counters. Atomic transition semantics are assumed; rollback/cross-transaction races need Go/SQL tests later.

There are three capped BFS explorations:

- Two members, open/seal/claim/sparse paths: 1,800 retained states, 19,521 accepted transitions checked.
- Up to three members, including admission of the third before seal: 1,200 retained states, 15,789 accepted transitions checked.
- An authenticated fully committed seed reaching raw/derived/proof-GC paths: 900 retained states, 9,406 accepted transitions checked.

All graphs hit their explicit caps. The nominal depth bounds are six/six/five; actual retained depths and operation coverage are recorded in results.json. Child transitions are checked even when their resulting state is not retained for further expansion. Summed retained-state count is 3,900, not a claim of globally unique states across seeds. Accepted transitions total 44,716; the graphs are **truncated**, not exhaustive bounded-depth or whole-state proofs. A separate 16-step trace demonstrates restore, effective-prior materialization, two-owner release, completion, raw/derived retirement and proof GC while the remaining owner still has raw bytes.

CAS-version equality is quotiented to current versus stale. Versions never wrap and comparisons use equality only; distinct stale numeric values are equivalent here. The model has two claim slots, no unbounded retry/liveness result, and one requeue per sparse member. Proof/header authenticity and exact payload verification are assumptions. Publication retry after terminal completion is an idempotent no-op.

## Fourteen decisive broken variants

All must fail an invariant/reference assertion; results.json records the prefix, operation and witness:

1. Drop current-history preparation fence.
2. Require retained committed proof origin to equal current history.
3. Drop aggregate native ownership/version fence (guard family, not a claim every constituent check is independently decisive).
4. Drop sparse exception version/current-assignment fence.
5. Treat effective committed prior as pending during materialization while a second claim remains pending.
6. Release all owners when only one releases.
7. GC proof while a native derived reader still depends on it.
8. Credit a skipped member as committed.
9. Select persisted data semantics from current admission flag.
10. Admit after committed seal.
11. Broaden exact ordinal sets to min/max (a hole occupied by a materialized exception).
12. Exclude a pending member without transferring its raw reference.
13. Double-credit terminal publication after reply loss.
14. Ignore authenticated admission-root binding on a paired-world token splice.

Limits still requiring runtime/expanded-model work: old/new backup mixtures, full restore snapshot rewind, arbitrary corruption, time/overdue/recovered events, per-record action authorization, multiple targets/groups, 16-change frame boundaries/HTTP global event order, object deletion/locked versions, actual SQL isolation/savepoints, schema predecessor refusal and bounded worker progress. Current normal-retention pending gates were audited separately; this model is not evidence that the new protocol is implemented or qualified.

## Exception cleanup model added after the full-load regressions

`python3 exception_cleanup.py` exhausts a separate finite relation for one sealed member and two independent protection owners: 656 states and 5,574 checked transitions, without a cap. It checks that every successful raw owner retains readable bytes, every remaining owner retains projection/custody, and the one-member logical raw-expiry count is exact. Five deliberately broken variants expose stale preparation owners, ignoring metadata owners during ordinary cleanup, double-counting an excluded member, ignoring an extended current raw period, and omitting a metadata-only expiry credit.

Atomic SQL transactions and authentic complete detached copies are assumptions. Owner mutations occur between the preparation snapshot and its atomic commit; a distinct post-copy authorization callback is **not** modeled. Late metadata-only extraction after native raw retirement is absent, and derived timing eligibility is abstracted. Runtime callback, policy, restart and cleanup regressions in `runtime-mapping.json` cover specific implementation cases; this finite model does not prove their Go/SQL implementation, general backup/restore, liveness, physical collection, throughput or the whole program. The original truncated explorations and the separate timed model keep their original scopes and counts.

The separate `exception_derived_accounting.py` extension checks exactly-once
logical derived-expiry credit in that same finite one-member/two-owner state
space. Native expiry credits the member only while it remains in the native
base; a materialized member gets its one credit from ordinary cleanup, regardless
of its current owner count. The active-owner-count variant reproduces the
accounting failure corrected in `1915b4b`, and omitting ordinary credit also
fails. Runtime three-member tests additionally cover physical raw collection,
owner release, real settlement, native credit one plus ordinary credit two, and
repeat credit zero. The model still assumes atomic transactions/authentic copies
and abstracts derived-time eligibility; the callback rollback and bounded
preparation boundary in `7735396` are runtime test/review obligations. This is
finite safety evidence, with no whole-program or liveness proof.


## Unfinished assignments and proof preparation (Store29)

`python3 unfinished_assignments.py` fully explores a separate three-member,
two-grant finite abstraction:1,573 states and5,017 edges. All-sparse pending,
raw-retired pending and completed derived retirement are reached. Five broken
variants produce counterexamples: decrementing on materialization, using active
bits alone for GC, decrementing on terminal replay, treating legacy nil as zero,
and dropping a slot with pending proof writes.

The invariant is `unfinished = count(assignments that are pending)`, including
assignments with zero active members. New claims increment both sides; first
publication/cancellation decrements both; sparse transfer and replay leave both
unchanged. Authentic legacy conversion reconstructs the exact value. Atomic
rollback preservation is assumed: this relation has no backend rollback, restore
or failed-commit implementation. A zero guard therefore excludes pending
assignments before derived proof collection, under the stated ownership,
authentication and atomicity assumptions.

The model's dirty flag abstracts unflushed proof preparation. It does not prove
Go alias behavior, backend overlay flush, SQL isolation, cryptography, restore,
filesystem barriers, worker fairness, liveness, deadlines or capacity. The raw
retirement event tail is an action label/assumption here; its exact-once behavior
is covered by backend regressions, not by a modeled event invariant. The runtime
mapping names those separate tests. An independent source/model review found no
remaining blocker in this bounded scope; it did not execute these checks.


## Post-model runtime and qualification properties

The Step-local terminal collector (`42e7216`), immutable-version final metadata
barrier (`0907f4d`), and derived-ready seed census (`38c07b6`, test-only) are
source/review/regression evidence, not added finite-model transitions. None of
the models represents staging files, durable work/active rows, file data flushes,
renames, directory barriers, read-side durability caches, successful Step return,
actual physical collection spans or reserve seed eligibility. The new mapping
rows name the corresponding implementation and tests.

All-sparse/unfinished safety in the finite assignment relation concerns whether
the native derived proof may retire. Actual old-history cancellation, portable
restore, delayed remote collection, and exact-version object deletion remain
separate source/backend/integration obligations. Logical expiry accounting is
not physical reclamation or actual consumed receipt/retirement timing. The OS
fsync and serializable-writer contracts are assumptions; neither physical
power-loss survival nor unbounded worker progress is established by these
models. Current qualification status and accepted cost gates remain in the
source-bound qualification record, independent of model closure.
## Current depth-bound reproduction (2026-11-11)

The original three explorations below remain retained and labeled as
state-cap truncated. A separate reproduction now covers every reachable
prefix within their same depth bounds (6, 6 and 5), without state-cap
truncation: 16,665, 39,541 and 2,623 states, respectively, with 163,637
accepted transitions checked in total. This is depth-bounded evidence,
not exhaustion of unbounded reachability or a Go/SQL/cryptographic,
liveness or capacity proof. See
`qualification/expanded-depth-20261111/expanded-results.json` for the exact
unchanged model hash and per-exploration bounds.

The initial manifest's README hash names its original documentation
revision. That exact text and its Git source are retained in
`qualification/expanded-depth-20261111/`; the original manifest and results
were preserved when later scope annotations were added here.


## HTTP members of a sealed group (E11, experimental, default off)

`python3 http_members.py` fully explores one closed, sealed, fully archived
HTTP evidence group of three exchanges: 911,136 states and 7,469,200 edges.
Two of the exchanges share one match handle. Two hold owners, one citation
and one action act at any point. Raw expiry is announced two exchanges at a
time. The design it abstracts is `docs/e11-http-evidence-groups.md`.

Checked in every reachable state:

- an exchange never answers as more available than it did before, and never
  becomes unknown before the history horizon;
- a held exchange stays fully readable, through the raw gate (as a copy),
  collection and the history horizon;
- every exchange announces its raw expiry at most once, exactly once by the
  time the announcement cursor completes or its copy expires, and a live
  copy has announced nothing;
- derived data is never retired before every raw expiry was announced, and
  the stages happen in order;
- the protection budget always equals the number of records that have an
  owner (overlapping owners, repeated releases, re-holding);
- cited evidence that expired has its provenance row, and no provenance row
  exists without a citation of expired evidence;
- a handle an action adopted resolves for ever after, and an adoption either
  takes effect completely or is refused.

Reached, so the checks are not vacuous: a copy that outlives collection and
the history horizon; an adopted handle with every exchange gone; a refused
adoption after expiry; two simultaneous owners; a partly announced group; a
released copy that expired to nothing; a provenance row; an adoption
between the raw and derived gates.

Six broken variants each produce a counterexample for the intended reason:
announcing a copied exchange, retiring derived data before the
announcements, refunding on every release, omitting provenance, dropping
tombstones with the derived data, and accepting an adoption without copying
the handle.

What this is not: every step is one atomic transaction by assumption, so it
says nothing about torn writes, SQL, concurrency inside the catalog or the
shared grouped transaction (the defect fixed in `fab4b42` was of that kind
and is outside this model). Sealed membership and coverage are taken as
exact (that is `model.py`'s subject). There is no clock, fairness, deadline,
capacity or cost property. The step-to-code table in the script is a reading
aid, not a refinement proof; the behaviour of the code is established by the
lifecycle tests listed in the design document.
