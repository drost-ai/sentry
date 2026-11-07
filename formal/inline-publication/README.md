# Small inline staging refinement reference

Run `python3 formal/inline-publication/check.py`. The checker compares an
independently structured old-route preparation/staging reference with the
composed staging protocol over23,040bounded cases: two records, two owned
sequences, two claimed/supplied digests plus malformed supplied bytes, two
canonical tags, in/out-of-scope metadata, registered/unregistered epochs and
five initial staged/committed states. Publication is a shared contract
assumption because `commitRecord` is unchanged. This is not a Go/SQL,
cryptographic, temporal, unbounded or deadline theorem.

Two controls must disagree with the reference: sequentially checking existing
bodies after sibling writes, and sharing errors by identity instead of exact
record index. The first would let an earlier valid body hide malformed bytes
in a fresh duplicate input. The second would reject a valid earlier record
because a conflicting sibling failed. Both also have actual PostgreSQL HTTP
regressions. Other real tests cover multiple parts, valid staging for a
schema-rejected record, authenticated-prefix revalidation, rollback, unchanged
large-body fallback and a real40001retry with caller-buffer mutation.

The argument fixes one transaction's starting state before any inline sibling
writes. A previously known valid body keeps the established idempotent resend
behavior. Every unknown input must pass its own digest check; successful new
parts then stage in input order, with exact per-item errors. Existing record
publication, duplicate receipts and all mutable authority/replay checks remain
inside the same transaction. The reference does not model mutations between
the old route's separate transactions; the composition selects one current
serializable snapshot and claims no result before commit. Existing backend
atomicity and same-commit journal/state guarantees remain assumptions supported
by the catalog/group assurance work, not re-proved here.
