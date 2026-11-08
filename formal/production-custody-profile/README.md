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
