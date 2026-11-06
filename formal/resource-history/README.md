# Bounded resource-history reference model

The model tracks native metadata, legacy custody, counted legacy ownership, bounded backfill, active work, exact-deletion completion, current history extension and metadata retirement. Each action represents an atomic successful catalog transaction. Extraction and new custody maintain aggregate ownership in the same action; backfill cannot authorize cleanup until complete. Terminal stuttering is explicit.

The pinned runner copies inputs, validates the TLC artifact hash, preserves logs and checks the correct model plus five guard-removal controls. Run `python3 scripts/formal/resource_history.py --tools /path/to/.formal-tools --out /new/result/path`.

All six cases passed. Removing backfill, legacy, native, work or current-horizon protection produces its expected invariant failure. This is a bounded three-member model, not a full inductive theorem, Go/SQL refinement, storage-engine proof, scheduler fairness argument or capacity/deadline proof. Exact object deletion and coherent restored inputs are assumptions connected to the separate physical/restore models and actual backend tests. Counts and ownership flags must be maintained by every production mutator; the syntactic write inventory is a review aid rather than a whole-program proof.

The first development run reached a terminal deadlock because the model omitted an explicit terminal stutter; its log remains in /private/tmp/e08-resource-history-model-first.log. The accepted run adds stuttering and checks every guard-removal control. No application test wait or product limit was relaxed.
