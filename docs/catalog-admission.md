# Experimental single-writer admission

The PostgreSQL configuration accepts `experimental_ingest_priority: true` only with one writer. The default remains false (the existing queue). Customer profiles do not enable it automatically. It is unqualified for customer capacity until the E08 acceptance gates pass.

The option changes admission order, with one database write transaction active throughout its attempt, retry and commit. Ingestion receives bounded preference. Within each class, requests remain FIFO; while ordinary work is queued, at most two ingestion grants precede the next ordinary grant. Ordinary archive, retention, authority and maintenance work continues. The bound is on grants, assuming operations return; it is not a bound in milliseconds. Global reader and backup collection barriers still apply.

A queued cancellation removes its request. A cancellation racing an already issued grant releases that grant before returning; repeated release is harmless. Cancellation after callback entry follows the existing database context/rollback behavior. The queue does not publish a receipt or state, and does not replace current lease, authority, protection, source, restore or same-commit journal checks. Concurrent three-writer mode cannot be combined with it.

For an isolated qualification fixture, `SENTRY_TEST_INGEST_PRIORITY=1` enables the one-writer path. Explicit three-lane compatibility cases keep their own selected mode. The workload artifact can bind `benchmarkIngestPriority=0|1` at build time; result metadata records the backend's actual reported isolation/admission mode. Workload, memory, CPU, capture and retention requirements do not change.

The source-tree model (`formal/admission/README.md`) and [Go/model results](customer-evidence.md#engineering-measurements) document safety scope. Only a controlled throughput result can decide whether the scheduling change is useful.
