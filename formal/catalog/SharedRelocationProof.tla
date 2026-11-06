---------------- MODULE SharedRelocationProof ----------------
EXTENDS SharedRelocation, TLAPS

THEOREM Initialization == Init => RelocationInvariant
BY Parameters, SMT DEF Init, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM PreparePreserves == Fault="none" /\ RelocationInvariant /\ Prepare => RelocationInvariant'
BY Parameters, SMT DEF Prepare, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM CopyReadyPreserves == Fault="none" /\ RelocationInvariant /\ CopyReady => RelocationInvariant'
BY Parameters, SMT DEF CopyReady, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM PublishPreserves == Fault="none" /\ RelocationInvariant /\ Publish => RelocationInvariant'
BY Parameters, SMT DEF Publish, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM CancelPreserves == Fault="none" /\ RelocationInvariant /\ Cancel => RelocationInvariant'
BY Parameters, SMT DEF Cancel, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM RetirePreserves == \A r \in Records:
 Fault="none" /\ RelocationInvariant /\ Retire(r) => RelocationInvariant'
BY Parameters, SMT DEF Retire, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM ProtectPreserves == \A r \in Records:
 Fault="none" /\ RelocationInvariant /\ Protect(r) => RelocationInvariant'
BY Parameters, SMT DEF Protect, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM ReleasePreserves == \A r \in Records:
 Fault="none" /\ RelocationInvariant /\ Release(r) => RelocationInvariant'
BY Parameters, SMT DEF Release, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM BeginReadPreserves == \A r \in Records:
 Fault="none" /\ RelocationInvariant /\ BeginRead(r) => RelocationInvariant'
BY Parameters, SMT DEF BeginRead, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM EndReadPreserves == \A r \in Records:
 Fault="none" /\ RelocationInvariant /\ EndRead(r) => RelocationInvariant'
BY Parameters, SMT DEF EndRead, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM AuthorizePreserves == \A f \in Files:
 Fault="none" /\ RelocationInvariant /\ Authorize(f) => RelocationInvariant'
BY Parameters, SMT DEF Authorize, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM DeletePreserves == \A f \in Files:
 Fault="none" /\ RelocationInvariant /\ Delete(f) => RelocationInvariant'
BY Parameters, SMT DEF Delete, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM CompletePreserves == \A f \in Files:
 Fault="none" /\ RelocationInvariant /\ Complete(f) => RelocationInvariant'
BY Parameters, SMT DEF Complete, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM UnsafeDeletePreserves == \A f \in Files:
 Fault="none" /\ RelocationInvariant /\ UnsafeDelete(f) => RelocationInvariant'
BY Parameters, SMT DEF UnsafeDelete, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM FenceHistoryPreserves == Fault="none" /\ RelocationInvariant /\ FenceHistory => RelocationInvariant'
BY Parameters, SMT DEF FenceHistory, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM NextPreserves == Fault="none" /\ RelocationInvariant /\ Next => RelocationInvariant'
BY PreparePreserves, CopyReadyPreserves, PublishPreserves, CancelPreserves, RetirePreserves, ProtectPreserves, ReleasePreserves, BeginReadPreserves, EndReadPreserves, AuthorizePreserves, DeletePreserves, CompletePreserves, UnsafeDeletePreserves, FenceHistoryPreserves, SMT DEF Next

StrongInvariant == Fault="none" /\ RelocationInvariant

THEOREM StrongInit == Fault="none" /\ Init => StrongInvariant
BY Initialization, SMT DEF StrongInvariant

THEOREM StrongStep == StrongInvariant /\ [Next]_vars => StrongInvariant'
BY NextPreserves, SMT DEF StrongInvariant, vars, RelocationInvariant, TypeOK, RelocationSafety, Representation, Files, Needed, ReadPinned, SourcePinned, StagePinned

THEOREM SharedRelocationSafety == Fault="none" /\ RelocationSpec => []RelocationSafety
BY StrongInit, StrongStep, PTL DEF RelocationSpec, StrongInvariant, RelocationInvariant

====================================================================
