# Catalog protocol verification

This development work verifies a specified catalog protocol and checks
selected implementation behavior. The Go binaries, PostgreSQL engine,
filesystems and object stores are not claimed formally verified.

Start with [the contract](catalog/contract.md) and
[the assurance ledger](catalog/assurance.json). The catalog write inventory
is a review aid, not a whole-program alias or side-effect analysis.

## Reproduce

Java and Python 3.12+ are prerequisites. Tools are fetched from pinned
upstream URLs into an operator-selected development directory, never into
runtime images. The initial native proof bundle is qualified on macOS
arm64; portable TLC checks can run wherever the required Java runtime is
available. Other native proof-tool platforms need their own pinned and
qualified bundle before a proof result is attributed to them.

```sh
python3 scripts/formal/fetch.py --tools /tmp/sentry-formal-tools
python3 scripts/formal/check.py --tools /tmp/sentry-formal-tools --out /tmp/sentry-formal-quick-1
python3 scripts/formal/check.py --suite full --tools /tmp/sentry-formal-tools --out /tmp/sentry-formal-full-1
python3 scripts/formal/check.py --suite proof --tools /tmp/sentry-formal-tools --out /tmp/sentry-formal-proof-1
python3 -m unittest discover -s scripts/formal -p 'test_*.py'
go run ./scripts/formalinventory
```

Each output directory must be new. The runner copies models/configurations,
checks the copies without source edits, ignores existing proof fingerprints
and uses a fresh cache for each proof module, and
retains logs and hashes. It runs each proof module separately: an imported
theorem statement does not establish that its proof was checked. It rejects
missing required checks, tool drift, timeout/interrupt, a wrong negative
control failure and incomplete/zero-obligation proofs. Timeouts terminate
only the runner's process group. No automatic cleanup or cache upgrade is
performed. For TLC-only bootstrap use `fetch.py --tlc-only`. A reviewer with the
digest-pinned archives can bootstrap offline with `fetch.py --cache DIR`.
See [November 17 tool requalification](tool-requalification-20261117/README.md).

`tools.lock.json` pins TLC v1.7.4 and the native TLAPS1.6.0-pre artifact
(version `bf665f4`, exact upstream asset `753937802`). TLAPS is explicitly a development pre-release. Its whole
extraction is compared with the hashed upstream archive before proof runs.
The selected backends are bundled Z3 4.8.9 and LS4. Isabelle certificate
replay is **not** claimed. These tools/backends are part of the trusted
verification base, not proved by this repository. TLC uses fingerprinted
state exploration; its reported state counts and collision estimates are
preserved in the logs. Parameterized safety proofs are a separate result.

The previous rolling-release asset was removed upstream. The replacement
was accepted only after all 139 finite checks/controls, 14 proof modules
(932 obligations), and positive/false-theorem controls for SMT, PTL and
Zenon passed. The old pin and exact adoption evidence are retained in
`tool-requalification-20261111/`; fetching never substitutes unpinned bytes.
The runner puts Java temporary modules inside its output directory. Local
TLC needs its RMI listener, and TLAPS uses `ps` to supervise backends; a
sandbox refusal is an execution failure, not a checked model or theorem.

TLC is MIT. TLAPS main code is BSD-2-Clause; its translate component is
LGPL2.1+LE. Tool dependencies remain in the development tool bundle and are
not linked into or redistributed with Sentry product images. Upstream
license/source links and exact artifact hashes are recorded in the lock.

## Models and proof scope

- `CatalogCore.tla`: atomic catalog publication, durable acknowledgments,
  detector checkpoint/input protection, claims/holds and verified copies,
  irreversible deletion authorization, external deletion, journal positions
  and floors, and catalog-owner replacement. Committed identities/positions
  are ghost history for proof; they are not an unbounded-storage design.
- `CatalogProof.tla`: initialization, each transition, stuttering and the
  temporal safety theorem. The theorem is parameterized by the record set
  and a natural generation bound; the finite TLC configurations do not
  bound that theorem. It assumes correct guard mode and declared parameters.
- `CatalogLanes.tla`: one outstanding prepared operation per lane,
  overlapping preparation, commit-time validation, abort, crash and delayed
  old-owner attempts. Its two-record configuration is a finite instance.
- `RetryResults.tla` and its proof: callback retries replace temporary outputs;
  a response must match the successful transaction. Known aborted attempts are
  covered; arbitrary ambiguous client retries are a separate obligation.
- `ReplayHistory.tla` and its proof: producer settlement prefixes, absence
  declarations, compaction, immutable settlement keys and restored-history
  rejection. Parameters include arbitrary positive sequence bounds and natural
  restore bounds. This is one registered epoch with a fixed logical source (target/producer), whose credentials share that source's
  namespace. An opaque full-request fingerprint distinguishes request details
  beyond the modeled prefix and absence set. Multiple epochs, mutable grants and cryptographic identity composition are not proved.
- `RestoreBoundary.tla` and its proof: sufficient preconditions for restoring
  references to exact remote versions. Pending deletion must be quiescent and
  the versions verified available. Both missing checks have counterexamples.
  This exposes a provider implementation obligation; it does not assert that
  current remote restore enforces those preconditions. Local isolated copies
  use the separate directory-ownership/backup argument.
- `CatalogLanesProof.tla`: queue typing, invariant preservation and formal
  refinement **between the lane model and core model**. This is not a proof
  that the current Go implementation refines either model.

Core finite checks include two and three records and one owner change.
`CoreLive` checks eventual detection under explicit weak fairness of the
abstract detector. No time bound, retention capacity or real scheduler
fairness follows from that result. Quiescent/protected states are allowed;
default deadlock checking is disabled explicitly. Reachability witness
configurations require publication, claims, deletion and all three lanes
outstanding, so safety success cannot hide a permanently inert protocol.

Negative controls deliberately permit deleting unprocessed/protected
records, claiming an already-deleting original, stale-owner writes,
pruning ahead of the consumer, duplicate journal positions, use of stale
prepared eligibility and publication from an aborted attempt. An expected
invariant counterexample is success for those controls, never for the
correct model. Witness configurations similarly negate the desired
reachable state and require its counterexample.

Not yet covered by these modules: composition across many producer epochs,
mutable authorization/policy semantics, arbitrary ambiguous external replies,
and enforcement of the remote-restore preconditions. Their obligations
remain in the ledger. New model checking/proofs and implementation evidence
must close them before claiming broader scope.

## Evidence

[Current protocol run](catalog/runs/protocol-fingerprints/results.json) passes all 41
cases, including the five separately checked proofs (397 obligations),
finite models, deliberately broken guards and reachability witnesses.
The two-sequence replay model checks 259,090 states; the restore model checks
5,836 states. Exact configurations, hashes and scope are in the ledger.

The replay model's development caught an unparenthesized Boolean next-state
assignment: a fault configuration left a variable unconstrained. The runner
rejected that runtime error rather than counting it as a counterexample.
The corrected models and every expected-failure case passed the complete run.
Proof attempts that needed additional intermediate lemmas remain local failed
records and are not counted as completed proofs.

The `catalog-models` workflow configures bounded pull-request checks and a
manual `models` suite containing larger finite configurations. It uses pinned
TLC only; native TLAPS remains the local pinned command. Hosted execution is
not claimed. `--suite models` runs all finite cases without proof tooling.

## Earlier evidence

[Core/lane run](catalog/runs/core-lanes-1/results.json) records all19 cases:
finite models, eight deliberately broken configurations, four reachability
witnesses and the separately checked proof modules. Raw synthetic model
traces are retained beside it, with machine paths normalized and both raw
and normalized hashes recorded. No customer/runtime evidence is used.

The first automated run's model cases passed but its proof invocation
incorrectly replaced the solver command with `z3` without stdin flags.
That run was rejected. The corrected runner uses the pinned bundle's
configured backend invocation; the complete successful rerun is the
recorded evidence. Failed proof development attempts were not counted as
completed proofs.

## Observed implementation traces

`TestReplayProtocolTrace` emits 38 synthetic observations from real Store calls:
publication, exact duplicate/content conflict, settlement, a new no-op key,
complete-request fingerprint conflicts, durable reopen, delayed old-history
requests and the restore-incarnation primitive. History belongs to a logical
source, not one credential. The trace's snapshot is the current logical state;
it does not test physical backup rewind or remote archive restoration.

```sh
SENTRY_REPLAY_TRACE_OUT=/tmp/replay-bbolt.json go test ./internal/store -run '^TestReplayProtocolTrace$' -count=1
SENTRY_TEST_CATALOG=postgresql SENTRY_TEST_WRITER_LANES=3 SENTRY_POSTGRES_REQUIRED=1 SENTRY_REPLAY_TRACE_OUT=/tmp/replay-pg.json go test ./internal/store -run '^TestReplayProtocolTrace$' -count=1
python3 scripts/formal/trace.py --trace /tmp/replay-pg.json --tools /tmp/sentry-formal-tools --out /tmp/replay-checked
python3 scripts/formal/trace.py --negative-control --trace /tmp/replay-pg.json --tools /tmp/sentry-formal-tools --out /tmp/replay-negative
```

Output files/directories must be new. The trace contains labels/outcomes and a
test-binary digest, without credentials or raw evidence. The checker requires
coverage of the declared cases and follows each observation through
`ReplayHistory`; a mismatched result/state blocks the trace. Both bbolt and
three-lane PostgreSQL traces consume all 38 steps (39 model states). Deliberately
changing an observed record produces the required deadlock counterexample.
This is finite trace conformance, not a proof of every Go execution. The
[checked traces](traces/runs/) retain inputs, generated models and results.

## Bounded settlement receipts

The [initial bounded-protocol run](catalog/runs/bounded-protocol/results.json) passed49
cases and428 proof obligations. `BoundedSettlement` adds31 obligations for the
[latest-receipt protocol](../docs/bounded-settlement-protocol.md): a
canonical key names its prefix, unknown closed prefixes cannot be accepted,
and restore/source guards preserve scoped identity. It includes four broken
guards and two reachability witnesses. Prefix completeness is delegated to the
existing settlement model/implementation; this is not a Go refinement. The
initial run was model-only. The runtime is now implemented under catalog
schema8, with component qualification and the finite observed traces below. The first malformed
model attempt is retained under the run's development-failure directory.

## Terminal metadata retirement

`TerminalRetirement.tla` checks the fused retirement against the ordinary
receipt/record lifecycle. `Fusion` proves the representation update equals
receipt creation, tombstone removal and receipt expiry composed in order.
`TerminalRetirementSafety` preserves protection, the replay floor, elapsed
horizons and lifetime outcome counts under the model's atomic actions.

The scope is one already-expired record whose identity and exact completed
intent pair are valid, with no payload or archive-custody reference and a
current store owner. Those are implementation obligations, not established by
this model. Horizon maturity only advances in this model; changing retention
settings or restore histories is outside its scope. It proves neither general
Go refinement nor runtime throughput. The implementation's differential test
compares early ordinary cleanup with delayed fused cleanup at the same final
time, including protected records and replay refusals, on both catalogs.

The integrated suite passes 56 cases and 469 obligations. The new proof has
41 obligations and the finite check has 44 states. Four omitted-guard/count
variants fail the required invariant, and a witness proves the direct path is
reachable. Evidence: `catalog/runs/terminal-retirement/results.json`.

The bounded settlement runtime now has two 18-step observed traces checked
against `BoundedSettlement`, on bbolt and PostgreSQL with three writers.
`python3 scripts/formal/bounded_trace.py --trace TRACE --tools TOOLS --out NEW`
checks a trace; `--negative-control` must reject a deliberately changed floor.
Evidence is in `traces/runs/bounded-protocol/`. Input validation and case coverage
are checked by the formal runner's Python tests. This is finite correspondence,
not a general implementation refinement.

## Compact catalog-outcome encoding

`CatalogPairPacking.tla` describes the shared fields and two optional phases of
schema 9's compact terminal outcomes. Four laws prove exact decoding for each
phase and preservation of its sibling when one phase is removed. Presence is
explicitly tagged, matching the implementation's nil/non-nil phase distinction.
These eight proof obligations concern pure encoding only: eligibility, atomic
publication, current authority, receipt membership and JSON parsing are separate
implementation obligations. They do not add a general Go-refinement theorem.

The integrated run now passes **57 checks and 477 obligations**: seven safety
models plus these four encoding laws. The first untagged optional-value model
left the new obligations unresolved; its failed run is preserved. The final
model uses explicit presence tags. Evidence:
`catalog/runs/catalog-pair-packing/results.json`. The runtime compares legacy
and packed representations through ordinary and fused retirement, including
protected records, exact history/counters and replay refusal, on both catalogs.

## Direct receipt references

`ReceiptReferences` models receipt-mediated retirement of already-expired
metadata. It covers both legacy range lookup and direct references, partial
phase compaction, source-floor/protection guards, removal of references with
the record, and pinning receipts while their metadata remains. The invariant
requires every reference to name a retained valid proof and an existing record;
legacy metadata also keeps its compacted proofs. Retired records have both
historical proofs and passed the modeled floor, protection and age gates.

The scoped inductive proof has 42 obligations. One- and two-record checks cover
201 and 40,401 states. Five broken variants violate the required invariant; a
witness reaches retirement. The integrated suite passes **66 checks and 519
obligations**: eight safety models plus four pure packing laws. The initial
model and a failed quantifier-scoping revision are preserved. The final revision
uses explicit quantifier scope and includes legacy proof pinning.

This model assumes validated receipt digest/source/index membership and current
authority; implementation tests cover those boundaries. It is not a Go/SQL,
cryptographic, provider or deadline proof. Direct retirement before receipt
creation remains covered separately by `TerminalRetirement`. Evidence:
`catalog/runs/receipt-references/results.json`.


## Indexed archive discovery

`IndexedWork.tla` checks the experimental production scheduler's routing
protocol: atomic admission/discovery/cursor publication, earlier-arrival rewinds,
young-group coverage, sparse retry deadlines, sticky draining after admission is
disabled, current worker roles and retirement. The two-entry positive case
explores 8,435,610 distinct states; 11 fault variants and 4 reachability witnesses
complete its 16-case scope. The three-entry configuration is present but not
qualified, and there is no cutoff theorem, unbounded indexed safety theorem,
wall-clock deadline proof or general Go refinement claim.

A model counterexample exposed a real deferred revisit advancing past an earlier
arrival; the retained Go regression reproduced it before correction. Seven
unsafe implementation variants fail intended assertions on both catalogs.
[The implementation contract and mapping](../docs/indexed-archive-work.md) and
[qualification](../docs/qualification/concurrency-runs/indexed-work-checks.json)
retain the actual scope and earlier failures.

## Proof tool replacement, 2026-11-06

The rolling TLAPS prerelease removed the old asset`706074158`; its current bytes
did not match the old pin and were refused. The historical lock is retained by
its SHA256 under`formal/tools-history/`. No mismatching archive was executed
under that lock.

The replacement official asset`713498269` was independently verified against
upstream's published SHA256`a24cc989…b19fa7df`. All pinned library files, Z3 and
Zenon match the earlier bundle; the proof manager and LS4 binary changed. An
isolated candidate replay discharged all 13 existing proof modules and 861
obligations before adoption. The lock now selects the immutable asset endpoint
with the required octet-stream header and exact archive/component digests.
Deletion of that upstream asset will fail explicitly, never select a newer one.

For a durable local development cache use`fetch.py --tools .formal-tools`;
that directory is ignored and release packaging reads only tracked public
paths. No proof tools are linked into Sentry runtime images. The existing
proof scope and trusted-backend limitations remain unchanged. The full combined
suite passes 142 cases with the final lock: 23 models, 79 unsafe variants, 27 reachability
witnesses and 13 proof modules / 861 obligations. The indexed scheduler has no new
inductive theorem merely because the earlier proofs replay.
[Replay evidence](../docs/qualification/concurrency-runs/formal-tool-replay-20261106.json).


## Shared-member relocation

`SharedRelocation.tla` / `SharedRelocationProof.tla` add the mixed-member boundary
needed by production shared storage. One serialized relocation moves current
live references to a fresh exact version while retired members remain retired;
old admitted readers and copy/staging pins protect their versions until done.
The proof checks 71 obligations for arbitrary finite record sets under its
explicit publication, current-job/owner and immutable-content assumptions.

The positive two-record configuration explores 2,265 states. Seven unsafe
variants and two witnesses cover partial expiry with a protected survivor and
an old reader after rebinding. The full replay passes 153 cases and 932 proof
obligations. Initial incomplete inductive invariants and failed proof attempts
are retained in [the evidence](../docs/qualification/concurrency-runs/shared-relocation-formal.json).
This is not a Go/filesystem refinement, arbitrary simultaneous-mover theorem,
space bound or unconditional progress/deadline proof. Production integration
and its domain revision checks need separate implementation qualification.
