---------------------- MODULE RestoreBoundaryProof ----------------------
EXTENDS RestoreBoundary, TLAPS
THEOREM Initialization == Init => RestoreInvariant
BY Parameters, SMT DEF Init, TypeOK, RestoreSafety, RestoreInvariant
THEOREM AuthorizePreserves == \A v \in Versions:
 Fault = "none" /\ RestoreInvariant /\ Authorize(v) => RestoreInvariant'
BY Parameters, SMT DEF Authorize, TypeOK, RestoreSafety, RestoreInvariant
THEOREM ExecutePreserves == \A v \in Versions:
 Fault = "none" /\ RestoreInvariant /\ Execute(v) => RestoreInvariant'
BY Parameters, SMT DEF Execute, TypeOK, RestoreSafety, RestoreInvariant
THEOREM SnapshotPreserves == Fault = "none" /\ RestoreInvariant /\ Snapshot => RestoreInvariant'
BY Parameters, SMT DEF Snapshot, TypeOK, RestoreSafety, RestoreInvariant
THEOREM RestorePreserves == Fault = "none" /\ RestoreInvariant /\ Restore => RestoreInvariant'
BY Parameters, SMT DEF Restore, TypeOK, RestoreSafety, RestoreInvariant
THEOREM NextPreserves == Fault = "none" /\ RestoreInvariant /\ Next => RestoreInvariant'
BY AuthorizePreserves, ExecutePreserves, SnapshotPreserves, RestorePreserves, SMT DEF Next
StrongInvariant == Fault = "none" /\ RestoreInvariant
THEOREM StrongInit == Fault = "none" /\ Init => StrongInvariant
BY Initialization, SMT DEF StrongInvariant
THEOREM StrongStep == StrongInvariant /\ [Next]_vars => StrongInvariant'
BY NextPreserves, SMT DEF StrongInvariant, vars, RestoreInvariant, TypeOK, RestoreSafety
THEOREM RestoreBoundarySafety == Fault = "none" /\ RestoreSpec => []RestoreSafety
BY StrongInit, StrongStep, PTL DEF RestoreSpec, StrongInvariant, RestoreInvariant
=======================================================================
