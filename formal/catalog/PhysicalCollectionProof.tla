------------------ MODULE PhysicalCollectionProof ------------------

EXTENDS PhysicalCollection, TLAPS

THEOREM Initialization == Init => CollectionInvariant
BY Parameters, SMT DEF Init, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM BeginReadPreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ BeginRead(o) => CollectionInvariant'
BY Parameters, SMT DEF BeginRead, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM EndReadPreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ EndRead(o) => CollectionInvariant'
BY Parameters, SMT DEF EndRead, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM WriteStagePreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ WriteStage(o) => CollectionInvariant'
BY Parameters, SMT DEF WriteStage, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM EndStagePreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ EndStage(o) => CollectionInvariant'
BY Parameters, SMT DEF EndStage, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM CancelPreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ Cancel(o) => CollectionInvariant'
BY Parameters, SMT DEF Cancel, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM PublishPreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ Publish(o) => CollectionInvariant'
BY Parameters, SMT DEF Publish, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM RetirePreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ Retire(o) => CollectionInvariant'
BY Parameters, SMT DEF Retire, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM ProtectPreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ Protect(o) => CollectionInvariant'
BY Parameters, SMT DEF Protect, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM ReleasePreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ Release(o) => CollectionInvariant'
BY Parameters, SMT DEF Release, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM AuthorizePreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ Authorize(o) => CollectionInvariant'
BY Parameters, SMT DEF Authorize, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM ExecutePreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ Execute(o) => CollectionInvariant'
BY Parameters, SMT DEF Execute, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM UnsafeErasePreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ UnsafeErase(o) => CollectionInvariant'
BY Parameters, SMT DEF UnsafeErase, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM CompletePreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ Complete(o) => CollectionInvariant'
BY Parameters, SMT DEF Complete, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM RecoverReadersPreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ RecoverReaders(o) => CollectionInvariant'
BY Parameters, SMT DEF RecoverReaders, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM RecoverStagePreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ RecoverStage(o) => CollectionInvariant'
BY Parameters, SMT DEF RecoverStage, Victim, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM QuiescePreserves ==
 Fault="none" /\ CollectionInvariant /\ Quiesce => CollectionInvariant'
BY Parameters, SMT DEF Quiesce, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM FencePreserves ==
 Fault="none" /\ CollectionInvariant /\ Fence => CollectionInvariant'
BY Parameters, SMT DEF Fence, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM CancelQuiescePreserves ==
 Fault="none" /\ CollectionInvariant /\ CancelQuiesce => CollectionInvariant'
BY Parameters, SMT DEF CancelQuiesce, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM CrashPreserves ==
 Fault="none" /\ CollectionInvariant /\ Crash => CollectionInvariant'
BY Parameters, SMT DEF Crash, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM EndReadUnreleasedPreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ EndReadUnreleased(o) => CollectionInvariant'
BY Parameters, SMT DEF EndReadUnreleased, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM EndStageUnreleasedPreserves == \A o \in Versions:
 Fault="none" /\ CollectionInvariant /\ EndStageUnreleased(o) => CollectionInvariant'
BY Parameters, SMT DEF EndStageUnreleased, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM NextPreserves == Fault="none" /\ CollectionInvariant /\ Next => CollectionInvariant'
BY EndReadUnreleasedPreserves, EndStageUnreleasedPreserves, BeginReadPreserves, EndReadPreserves, WriteStagePreserves, EndStagePreserves, CancelPreserves, PublishPreserves, RetirePreserves, ProtectPreserves, ReleasePreserves, AuthorizePreserves, ExecutePreserves, UnsafeErasePreserves, CompletePreserves, RecoverReadersPreserves, RecoverStagePreserves, QuiescePreserves, FencePreserves, CancelQuiescePreserves, CrashPreserves, SMT DEF Next, ObjectStep

StrongInvariant == Fault="none" /\ CollectionInvariant

THEOREM StrongInit == Fault="none" /\ Init => StrongInvariant
BY Initialization, SMT DEF StrongInvariant

THEOREM StrongStep == StrongInvariant /\ [Next]_vars => StrongInvariant'
BY NextPreserves, SMT DEF StrongInvariant, vars, CollectionInvariant, TypeOK, Representation, CollectionSafety, Phases

THEOREM PhysicalCollectionSafety == Fault="none" /\ CollectionSpec => []CollectionSafety
BY StrongInit, StrongStep, PTL DEF CollectionSpec, StrongInvariant, CollectionInvariant

====================================================================
