# Production custody runtime configuration

`custody_runtime: grouped-v1` explicitly assembles the measured runtime through
normal platform configuration: one PostgreSQL writer with ingest priority,
authenticated record/custody/pending/journal routing, inline HTTP commit,
archive placement references and transaction-local group-summary serialization.
Archive publication is bounded to 256 records. Selection requires explicit group
periods/budgets, indexed archive, and metadata journal age/admission bounds.
It changes no capture or authority rule. Empty selection keeps existing defaults.

Activation follows recovery at the end of Open, before serving, matching the
previous test setup boundary. Local and customer profiles bind the selection to
the reviewed plan and generated configuration; an older release must advertise
the configuration feature or is refused. Independent real PostgreSQL enable,
disable, re-enable, public archive/body and restart probes pass. Broader affected
race suites pass. The initial journey failures were test setup mistakes: a wrong
constant and an absent scoped reader grant. They are retained, not runtime claims.

Q01 can select this real path with SENTRY_Q01_CUSTODY_RUNTIME=grouped-v1; benchmark
setup then skips its runtime activations. Reports distinguish effective inline
activation from a requested linker flag. Namespace auditing remains fixed at no
more than 128 compiled names, contains no payloads, and now rejects unattributed
read attempts as well as mutations. Earlier 5648 unknown reads remain disclosed.

Configuration support is not a capacity, provider or release qualification.
The strict repeated workload, retirement reserve, sustained/aged state and
recovery tests remain required. Offline schema coordination is separate work.

## Complete-frame runtime

`custody_runtime: grouped-v2` adds complete native custody-frame publication to
the same configuration prerequisites and single-writer assembly. It retains
ordinary custody rows, existing event schemas, and the existing catalog schemas.
The selected release must advertise `grouped_custody_runtime_v2`; support for v1
alone is insufficient. Activation occurs after recovery and before serving.

The first algorithm skips preparation below 64 native members and falls back for
unsupported shapes/states. It never changes segment packing or drops input.
Frame payloads contain at most 16 changes; several group keys may produce more
than 16 frames in one segment. Each full frame is admitted at its first member's
position, including its actual journal byte/slot cost. The maximum dependency of
the frame's current group protects every member.

Eligible native history and frame revisions use the segment's one immutable
transaction observation timestamp. This differs from per-member clock sampling;
it is not durable completion time or a receipt-latency clock. Ordinary custody,
projection, queue and event publication still share one commit. Current record
assignment is rechecked before publication; obsolete segment work cannot
overwrite a reconciler's newer assignment.

Both profiles pass public custody/body and configuration-restart tests. Full
affected race suites pass locally. The new Linux reference is still being
qualified. Selecting v2 does not assert sustained capacity or enable the separate
authenticated linked-storage proposal.
