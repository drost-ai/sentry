# Scoped native-reader foundation

This is an isolated, inactive foundation. Store does not create native read
tickets, install the catalog hook, or use scoped collection yet. It cannot
improve the running product or qualify CR-08 on its own.

`python3 formal/scoped-native-readers/check.py --out NEW_DIRECTORY` explores a
finite two-resource/two-reader protocol with backup, retirement, cancellation,
collection and generation reuse. The retained reference checks 14,738 states
and 90,250 transitions. Removing late-pin refusal, waiting for existing pins,
or the backup barrier yields distinct counterexamples. Reachable progress
examples include unrelated readers entering during collection and unrelated
pins not prolonging it. Reachability is not a fairness or deadline proof.

The Go primitive pins exact resource bindings. A collector closes its resource
before waiting without the writer; existing holders can finish, and a late first
pin expires explicitly. Completed generation fences remain after collection.
A bounded 4,096-entry fence history uses a watermark: once a detailed fence is
forgotten, old tickets fail on a new pin, while fresh snapshots and generations
proceed. Backup snapshots hold a global pin. Cancellation and failed effects
release closing state; only an actually committed, reauthorized physical effect
may install a retirement fence. Epoch exhaustion is checked before the effect.
Ten repeated race runs pass, including duplicate effects and fence eviction.
The finite model does not cover bounded-fence pruning; that has runtime unit
coverage only and needs an extended model before integration acceptance.

The optional catalog context hook covers native point, batch, global, subset,
key-only, scan and bucket-list reads. A refused admission remains a sticky error,
including when the callback ignores it. PostgreSQL covers the optional combined
overlay API; bbolt has no such API. Full native catalog race suites pass:
bbolt 7.078 s and required PostgreSQL 25.763 s. Test development exposed three
harness errors (unsupported interface assertion, parent test handle in a subtest,
and a callback signature); their failed logs are retained. The corrected
conformance passes. These were not runtime safety findings.

The actual PostgreSQL lock check holds a point or global reader on one resource
while truncating an unrelated retired slot. Both cases pass. This demonstrates
those query shapes on eight provisioned slots; other plans and larger live sets
still require qualification. It does not establish bounded lock waits generally.

Integration obligations remain: create a ticket before the backend snapshot;
release it on every callback/retry/exit; pin every physical content read; retain
the global backup barrier; recheck current history, physical binding and lease
in the effect transaction; bound backend lock acquisition; propagate expiration
without false absence or silent callback replay; and test both backends through
Store APIs under races, restart, restore and deliberate guard removal. Shared
payload and remote-stream lifetimes remain separate safety obligations.

Neither the finite reference nor these tests prove Go/SQL refinement,
cryptography, physical durability, deadlines or sustained capacity.
