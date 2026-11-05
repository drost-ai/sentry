------------------- MODULE LifecycleCohortsProof -------------------
EXTENDS LifecycleCohorts, TLAPS

THEOREM Initialization == Init => CohortInvariant
BY Parameters, SMT DEF Init, CohortInvariant, TypeOK, PhaseOK, Representation, CohortSafety

THEOREM PreparePreserves == Fault = "none" /\ CohortInvariant /\ Prepare => CohortInvariant'
BY Parameters, SMT DEF Prepare, Eligible, CohortInvariant, TypeOK, PhaseOK, Representation, CohortSafety
THEOREM SourcePreserves == \A r \in Members:
 Fault = "none" /\ CohortInvariant /\ ChangeSource(r) => CohortInvariant'
BY Parameters, SMT DEF ChangeSource, CohortInvariant, TypeOK, PhaseOK, Representation, CohortSafety
THEOREM PublishPreserves == Fault = "none" /\ CohortInvariant /\ Publish => CohortInvariant'
BY Parameters, SMT DEF Publish, CohortInvariant, TypeOK, PhaseOK, Representation, CohortSafety
THEOREM RetirePreserves == \A a \in 1..MaxOwner, h \in 1..MaxHistory:
 Fault = "none" /\ CohortInvariant /\ Retire(a,h) => CohortInvariant'
BY Parameters, SMT DEF Retire, Chosen, Eligible, CohortInvariant, TypeOK, PhaseOK, Representation, CohortSafety
THEOREM ExceptionPreserves == \A r \in Members, a \in 1..MaxOwner, h \in 1..MaxHistory:
 Fault = "none" /\ CohortInvariant /\ RetireException(r,a,h) => CohortInvariant'
BY Parameters, SMT DEF RetireException, Eligible, CohortInvariant, TypeOK, PhaseOK, Representation, CohortSafety
THEOREM ProtectPreserves == \A r \in Members:
 Fault = "none" /\ CohortInvariant /\ Protect(r) => CohortInvariant'
BY Parameters, SMT DEF Protect, CohortInvariant, TypeOK, PhaseOK, Representation, CohortSafety
THEOREM ReleasePreserves == \A r \in Members:
 Fault = "none" /\ CohortInvariant /\ Release(r) => CohortInvariant'
BY Parameters, SMT DEF Release, CohortInvariant, TypeOK, PhaseOK, Representation, CohortSafety
THEOREM ReadyPreserves == \A r \in Members:
 Fault = "none" /\ CohortInvariant /\ SetReady(r) => CohortInvariant'
BY Parameters, SMT DEF SetReady, CohortInvariant, TypeOK, PhaseOK, Representation, CohortSafety
THEOREM OwnerPreserves == Fault = "none" /\ CohortInvariant /\ ChangeOwner => CohortInvariant'
BY Parameters, SMT DEF ChangeOwner, CohortInvariant, TypeOK, PhaseOK, Representation, CohortSafety
THEOREM HistoryPreserves == Fault = "none" /\ CohortInvariant /\ ChangeHistory => CohortInvariant'
BY Parameters, SMT DEF ChangeHistory, CohortInvariant, TypeOK, PhaseOK, Representation, CohortSafety

THEOREM ExactCounts == CohortInvariant =>
 Cardinality(reported) = Cardinality(receiptRetired)
BY Parameters, SMT DEF CohortInvariant, CohortSafety
THEOREM PublicationPreservesLogicalFacts ==
 Fault = "none" /\ CohortInvariant /\ Publish =>
 retired' = retired /\ (\A r \in Records: stored'[r] = current'[r])
BY Parameters, SMT DEF Publish, CohortInvariant, PhaseOK, Representation
THEOREM KeptMembersPreserveFacts ==
 \A a \in 1..MaxOwner, h \in 1..MaxHistory:
 Fault = "none" /\ CohortInvariant /\ Retire(a,h) =>
 (\A r \in frame \ Chosen: r \in exceptions' /\ stored'[r] = stored[r])
BY Parameters, SMT DEF Retire, Chosen, CohortInvariant, TypeOK, PhaseOK, Representation, CohortSafety

THEOREM NextPreserves == Fault = "none" /\ CohortInvariant /\ Next => CohortInvariant'
BY PreparePreserves, SourcePreserves, PublishPreserves, RetirePreserves,
 ExceptionPreserves, ProtectPreserves, ReleasePreserves, ReadyPreserves,
 OwnerPreserves, HistoryPreserves, SMT DEF Next
StrongInvariant == Fault = "none" /\ CohortInvariant
THEOREM StrongInit == Fault = "none" /\ Init => StrongInvariant
BY Initialization, SMT DEF StrongInvariant
THEOREM StrongStep == StrongInvariant /\ [Next]_vars => StrongInvariant'
BY NextPreserves, SMT DEF StrongInvariant, vars, CohortInvariant, TypeOK,
 PhaseOK, Representation, CohortSafety
THEOREM LifecycleCohortSafety == Fault = "none" /\ CohortSpec => []CohortSafety
BY StrongInit, StrongStep, PTL DEF CohortSpec, StrongInvariant, CohortInvariant
===================================================================
