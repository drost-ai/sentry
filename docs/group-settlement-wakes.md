# Durable settlement wakeups

A derived group blocked by producer replay floors registers one waiter per
blocked group/source pair. The key is source, required sequence, group. This
is group-level scheduling metadata; it adds no row for ordinary members and
does not infer exact membership from source bounds.

When an authenticated settlement advances its verified floor, one source wake
commits in that same transaction. The group worker drains at most 32 eligible
waiters per pass under its current lease. Each drained waiter reschedules the
group and is removed atomically. A partially drained source wake survives for
the next pass. The worker looks up the current floor rather than trusting a
floor copied into the hint. It never settles, marks missing or retires evidence
on the basis of a wakeup.

Source-blocked groups use a 30-second fallback, rather than a one-second poll.
The durable wake normally shortens that delay. Existing catalogs need no
eager backfill: their next blocked retirement registers the waiter. Derived
retirement and group-history retirement remove any remaining waiters. Complete
backup/restore rewinds floors, waiters and wakes together; none escapes the
catalog as an external group reference.

The real 35-group regression proves failed settlement and failed wake-drain
transactions roll back, restart preserves pending work, seven-waiter passes
stay bounded, and a later retirement still executes the authoritative guards.
It passes on bbolt and PostgreSQL under race. Removing settlement's wake write
makes it fail. Full Store races pass on both backends.

These hints reduce discovery work. A permanently stalled producer still has
its truthful replay fence; source isolation and sustained capacity remain
separate E09 acceptance requirements.
