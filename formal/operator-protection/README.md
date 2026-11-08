# Bounded public operator and protection qualification

The opt-in reference-v1 profile adds eight scheduled public operations per second,
at most four concurrent calls, with two-second deadlines per public request.
Every scheduled slot, including refused/cancelled/late work, has an outcome. The
normal workload input, resource limits, archive and retention stay unchanged.

Preparation selects 32 benign sensor log fragments and 32 complete HTTP exchanges
through public queries, checks all IDs are unique, then assigns disjoint 32-record
hold/preservation sets. Both raw envelopes and both full 4096-byte HTTP parts must
verify against the envelope, with canonical body URLs. Raw identity must hash to
the requested ID. Queries, point reads and exact/current incident revisions check
their returned identity and revision, not only a 200 status.

After crossing raw expiry, all protected bytes must still match. Every preserved
record must show actual routine ExpiredAt with the preserved copy as its only
source. Releasing the first hold must allow 30 records and all their bodies to
expire while two remain under the independently named, exactly validated second
hold. Those two must still read correctly after demonstrated retention progress;
after its release they must also expire. Only known-success identities returning
explicit evidence_expired or not_found count; missing-copy, denial, timeout and
server errors fail. Completion counts include all 32 records and 32 HTTP bodies.

Independent review discovered and closed false-pass gaps in the first harness.
Five broken-control oracles fail semantically; the final focused tests/races pass.
This is test-harness assurance, not proof of runtime protection or capacity. The
actual mature, sustained, reserve and aged workload runs remain empirical gates.
