-------------------- MODULE BoundedSettlementProof --------------------
EXTENDS BoundedSettlement, TLAPS

THEOREM Initialization == Init => BoundedInvariant
BY Parameters, SMT DEF Init, BoundedInvariant, TypeOK, ClosedHistory, LastSound,
 BoundedSafety, NoRebinding, ReplySound, Histories, Numbers, Bindings, NoReply

THEOREM SubmitPreserves ==
 \A source \in Sources,rh \in Histories,key \in Numbers,n \in Numbers,fp \in Fingerprints:
 Fault = "none" /\ BoundedInvariant /\ Submit(source,rh,key,n,fp) => BoundedInvariant'
BY Parameters, SMT DEF Submit, BoundedInvariant, TypeOK, ClosedHistory, LastSound,
 BoundedSafety, NoRebinding, ReplySound, Histories, Numbers, Bindings, NoReply

THEOREM LegacyPreserves ==
 \A n \in Numbers: Fault = "none" /\ BoundedInvariant /\ LegacyAdvance(n) => BoundedInvariant'
BY Parameters, SMT DEF LegacyAdvance, BoundedInvariant, TypeOK, ClosedHistory, LastSound,
 BoundedSafety, NoRebinding, ReplySound, Histories, Numbers, Bindings, NoReply

THEOREM SnapshotPreserves ==
 Fault = "none" /\ BoundedInvariant /\ Snapshot => BoundedInvariant'
BY Parameters, SMT DEF Snapshot, BoundedInvariant, TypeOK, ClosedHistory, LastSound,
 BoundedSafety, NoRebinding, ReplySound, Histories, Numbers, Bindings, NoReply

THEOREM RestorePreserves ==
 Fault = "none" /\ BoundedInvariant /\ Restore => BoundedInvariant'
BY Parameters, SMT DEF Restore, BoundedInvariant, TypeOK, ClosedHistory, LastSound,
 BoundedSafety, NoRebinding, ReplySound, Histories, Numbers, Bindings, NoReply

THEOREM NextPreserves == Fault = "none" /\ BoundedInvariant /\ Next => BoundedInvariant'
BY SubmitPreserves, LegacyPreserves, SnapshotPreserves, RestorePreserves, SMT DEF Next

StrongInvariant == Fault = "none" /\ BoundedInvariant
THEOREM StrongInit == Fault = "none" /\ Init => StrongInvariant
BY Initialization, SMT DEF StrongInvariant
THEOREM StrongStep == StrongInvariant /\ [Next]_vars => StrongInvariant'
BY NextPreserves, SMT DEF StrongInvariant, vars, BoundedInvariant, TypeOK,
 ClosedHistory, LastSound, BoundedSafety, NoRebinding, ReplySound
THEOREM BoundedReceiptSafety == Fault = "none" /\ BoundedSpec => []BoundedSafety
BY StrongInit, StrongStep, PTL DEF BoundedSpec, StrongInvariant, BoundedInvariant
========================================================================
