# Extracted evidence rediscovery

A raw-protected sensor exception can be extracted after the ordinary sensor
planner passed its old observed-time key. Waking a target does not rewind that
exclusive cursor. The known-success held bytes therefore survived their final
owner release in the strict full-load run.

The extraction callback now records both raw and derived deferred discovery and
wakes target maintenance in the extraction transaction. Hold release (including
an authorized retry of an already released hold) and preservation claim release
also re-enter ordinary discovery. Current policy, custody and every remaining
owner are still checked by normal expiry; no protection is removed implicitly.
Only exceptions and explicit owner releases incur this work.

A real two-group fixture fails before the fix. The first negative log is a
withdrawn test-format mistake (HTTP reader used for sensor bytes); negative-2 is
the valid liveness failure. Four final cases cover late extraction, old released
hold replay, claim release and complete extraction/discovery rollback. They pass
under race on bbolt and PostgreSQL. Independently removing each of three repair
paths fails its intended subcase on both backends. Full retention, preservation
and operator-harness race suites also pass.

This prevents new stranding and repairs older still-held copies at owner release.
Previously released historical copies need a covered replay/repair boundary; no
automatic whole-catalog backfill is claimed. The failed host run remains retained,
and strict full-load repetition is required before accepting the repair there.
