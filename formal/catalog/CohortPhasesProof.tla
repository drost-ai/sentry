--------------------- MODULE CohortPhasesProof ---------------------
EXTENDS CohortPhases, TLAPS
THEOREM Initialization == Init => PhaseInvariant
BY Parameters, SMT DEF Init, PhaseInvariant, TypeOK, PhaseSafety, Keys, Phases, Parts
THEOREM CompactPreserves == \A k \in Keys:
 Fault="none" /\ PhaseInvariant /\ Compact(k) => PhaseInvariant'
BY Parameters, SMT DEF Compact, PhaseInvariant, TypeOK, PhaseSafety, Keys, Phases, Parts
THEOREM DropPreserves == \A r \in Records:
 Fault="none" /\ PhaseInvariant /\ Drop(r) => PhaseInvariant'
BY Parameters, SMT DEF Drop, PhaseInvariant, TypeOK, PhaseSafety, Keys, Phases, Parts
THEOREM ExpirePreserves == \A k \in Keys:
 Fault="none" /\ PhaseInvariant /\ Expire(k) => PhaseInvariant'
BY Parameters, SMT DEF Expire, PhaseInvariant, TypeOK, PhaseSafety, Keys, Phases, Parts
THEOREM OutcomeHorizonPreserves == \A r \in Records:
 Fault="none" /\ PhaseInvariant /\ SetOutcomeAge(r) => PhaseInvariant'
BY Parameters, SMT DEF SetOutcomeAge, PhaseInvariant, TypeOK, PhaseSafety, Keys, Phases, Parts
THEOREM RecordHorizonPreserves == \A r \in Records:
 Fault="none" /\ PhaseInvariant /\ SetRecordAge(r) => PhaseInvariant'
BY Parameters, SMT DEF SetRecordAge, PhaseInvariant, TypeOK, PhaseSafety, Keys, Phases, Parts
THEOREM ReceiptHorizonPreserves == \A k \in Keys:
 Fault="none" /\ PhaseInvariant /\ SetReceiptAge(k) => PhaseInvariant'
BY Parameters, SMT DEF SetReceiptAge, PhaseInvariant, TypeOK, PhaseSafety, Keys, Phases, Parts
THEOREM ProtectPreserves == \A r \in Records:
 Fault="none" /\ PhaseInvariant /\ Protect(r) => PhaseInvariant'
BY Parameters, SMT DEF Protect, PhaseInvariant, TypeOK, PhaseSafety, Keys, Phases, Parts
THEOREM ReleasePreserves == \A r \in Records:
 Fault="none" /\ PhaseInvariant /\ Release(r) => PhaseInvariant'
BY Parameters, SMT DEF Release, PhaseInvariant, TypeOK, PhaseSafety, Keys, Phases, Parts
THEOREM SettlePreserves == \A r \in Records:
 Fault="none" /\ PhaseInvariant /\ Settle(r) => PhaseInvariant'
BY Parameters, SMT DEF Settle, PhaseInvariant, TypeOK, PhaseSafety, Keys, Phases, Parts
THEOREM RemovedDetailDoesNotReturn == \A r \in Records:
 Fault="none" /\ PhaseInvariant /\ SetOutcomeAge(r) => detail' = detail
BY Parameters, SMT DEF SetOutcomeAge
THEOREM NextPreserves == Fault="none" /\ PhaseInvariant /\ Next => PhaseInvariant'
BY CompactPreserves, DropPreserves, ExpirePreserves, OutcomeHorizonPreserves,
 RecordHorizonPreserves, ReceiptHorizonPreserves, ProtectPreserves, ReleasePreserves,
 SettlePreserves, SMT DEF Next
StrongInvariant == Fault="none" /\ PhaseInvariant
THEOREM StrongInit == Fault="none" /\ Init => StrongInvariant
BY Initialization, SMT DEF StrongInvariant
THEOREM StrongStep == StrongInvariant /\ [Next]_vars => StrongInvariant'
BY NextPreserves, SMT DEF StrongInvariant, vars, PhaseInvariant, TypeOK, PhaseSafety, Keys, Phases, Parts
THEOREM CohortPhaseSafety == Fault="none" /\ PhaseSpec => []PhaseSafety
BY StrongInit, StrongStep, PTL DEF PhaseSpec, StrongInvariant, PhaseInvariant
===================================================================
