---------------------- MODULE RetryResultsProof ----------------------
EXTENDS RetryResults, TLAPS

THEOREM Initialization == Init => RetryInvariant
BY Parameters, SMT DEF Init, TypeOK, AttemptValues, OutcomeValues, ResponseMatchesCommit, RetryInvariant

THEOREM PreparePreserves ==
 \A d \in Decisions, n \in 0..1:
  Fault = "none" /\ RetryInvariant /\ Prepare(d,n) => RetryInvariant'
BY Parameters, SMT DEF Prepare, Decisions, TypeOK, AttemptValues, OutcomeValues, ResponseMatchesCommit, RetryInvariant

THEOREM CommitPreserves ==
 Fault = "none" /\ RetryInvariant /\ Commit => RetryInvariant'
BY Parameters, SMT DEF Commit, Decisions, TypeOK, AttemptValues, OutcomeValues, ResponseMatchesCommit, RetryInvariant

THEOREM AbortPreserves ==
 Fault = "none" /\ RetryInvariant /\ Abort => RetryInvariant'
BY Parameters, SMT DEF Abort, Decisions, TypeOK, AttemptValues, OutcomeValues, ResponseMatchesCommit, RetryInvariant

THEOREM CrashBeforeCommitPreserves ==
 Fault = "none" /\ RetryInvariant /\ CrashBeforeCommit => RetryInvariant'
BY Parameters, SMT DEF CrashBeforeCommit, Decisions, TypeOK, AttemptValues, OutcomeValues, ResponseMatchesCommit, RetryInvariant

THEOREM ReplyPreserves ==
 Fault = "none" /\ RetryInvariant /\ Reply => RetryInvariant'
BY Parameters, SMT DEF Reply, Decisions, TypeOK, AttemptValues, OutcomeValues, ResponseMatchesCommit, RetryInvariant

THEOREM ExhaustPreserves ==
 Fault = "none" /\ RetryInvariant /\ Exhaust => RetryInvariant'
BY Parameters, SMT DEF Exhaust, Decisions, TypeOK, AttemptValues, OutcomeValues, ResponseMatchesCommit, RetryInvariant

THEOREM NextPreserves == Fault = "none" /\ RetryInvariant /\ Next => RetryInvariant'
BY PreparePreserves, CommitPreserves, AbortPreserves, CrashBeforeCommitPreserves,
   ReplyPreserves, ExhaustPreserves, SMT DEF Next

StrongInvariant == Fault = "none" /\ RetryInvariant
THEOREM StrongInit == Fault = "none" /\ Init => StrongInvariant
BY Initialization, SMT DEF StrongInvariant

THEOREM StrongStep == StrongInvariant /\ [Next]_vars => StrongInvariant'
BY NextPreserves, SMT DEF StrongInvariant, vars, TypeOK, AttemptValues, OutcomeValues, ResponseMatchesCommit, RetryInvariant

THEOREM RetryResultSafety == Fault = "none" /\ RetrySpec => []ResponseMatchesCommit
BY StrongInit, StrongStep, PTL DEF RetrySpec, StrongInvariant, RetryInvariant
======================================================================
