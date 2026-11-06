# E08 group retirement safety

`GroupRetirement.tla` models one group with immutable sealed membership, independent owner references, raw/derived exception copies, current worker generation and period checks, pending custody, mandatory-consumer progress, source settlement and readers/backup pins. Atomic actions represent successful serializable catalog commits. Aborts and retries that commit nothing are stuttering; externally ambiguous retries require the implementation's idempotent current-state checks.

Run with pinned tools, without fetching or installing anything:

```
python3 scripts/formal/groups.py --tools /path/to/.formal-tools --out /new/output/path
```

The runner copies models/configurations, verifies the pinned tool archive/components, disables proof fingerprints and retains source/tool hashes and every check. Missing required checks, timeout, wrong negative-control failures and incomplete proofs fail the run. Initial syntax/type-premise development failures are retained outside the accepted run in `/private/tmp/e08-group-model-first`, `-second` and `/private/tmp/e08-group-formal-1`.

The accepted bounded configuration has two members, two owners (one requiring raw bytes), one owner takeover and one reader/backup pin. It explored 49,858 distinct states. Nine guard-removal controls and three reachability witnesses produced their exact expected invariant failures. The selected proof module checked 19 obligations, including independent-owner release, current owner/period/consumer/custody/source requirements, late raw protection and reader exclusion.

These selected parameterized obligations are **not a full inductive safety theorem**. The complete bounded model is checked separately. No Go/SQL refinement, physical storage-engine theorem, host-loss guarantee, retention-capacity proof, elapsed-time guarantee or scheduler fairness follows. Separate existing restore/physical-collection models supply assumptions about atomic restore fences, exact resource identity and synchronous local I/O. Tests must connect those assumptions to each backend, worker and public API.

The model exposed the need to extract a citation created after raw retirement again at derived retirement; that case is a real implementation regression test. Source summaries represent bounds; the source-floor guard does not infer exact membership from them. Group validation is performed from transactional summaries maintained when work/protection is created, rather than by scanning ordinary members during retirement.

Results: [group formal run](../../docs/qualification/e08-runs/group-formal/results.json). Throughput and whole-implementation qualification remain separate epic gates.
