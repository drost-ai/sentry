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
checks the copies without source edits, disables proof fingerprints, and
retains logs and hashes. It runs each proof module separately: an imported
theorem statement does not establish that its proof was checked. It rejects
missing required checks, tool drift, timeout/interrupt, a wrong negative
control failure and incomplete/zero-obligation proofs. Timeouts terminate
only the runner's process group. No automatic cleanup or cache upgrade is
performed. For TLC-only bootstrap use `fetch.py --tlc-only`.

`tools.lock.json` pins TLC v1.7.4 and the native TLAPS1.6.0-pre artifact
(version00846ce). TLAPS is explicitly a development pre-release. Its whole
extraction is compared with the hashed upstream archive before proof runs.
The selected backends are bundled Z3 4.8.9 and LS4. Isabelle certificate
replay is **not** claimed. These tools/backends are part of the trusted
verification base, not proved by this repository. TLC uses fingerprinted
state exploration; its reported state counts and collision estimates are
preserved in the logs. Parameterized safety proofs are a separate result.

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
  restore bounds. This is one registered epoch with a fixed owner. Multiple
  epochs, mutable grants and cryptographic identity composition are not proved.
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

[Current protocol run](catalog/runs/protocol-final/results.json) passes all 41
cases, including the five separately checked proofs (397 obligations),
finite models, deliberately broken guards and reachability witnesses.
The two-sequence replay model checks 91,826 states; the restore model checks
4,170 states. Exact configurations, hashes and scope are in the ledger.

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
