------------------ MODULE ReceiptReferencesProof ------------------
EXTENDS ReceiptReferences, TLAPS
THEOREM Initialization == Init => ReferenceInvariant
BY Parameters, SMT DEF Init, ReferenceInvariant, TypeOK, ReferenceSafety, Representation, Keys, Phases, ForRecord
THEOREM CompactPreserves == \A r \in Records,p \in Phases,legacy \in BOOLEAN:
 Fault="none" /\ ReferenceInvariant /\ Compact(r,p,legacy) => ReferenceInvariant'
BY SMT DEF Compact, AliasKey, ReferenceInvariant, TypeOK, ReferenceSafety, Representation, Keys, Phases, ForRecord
THEOREM DropPreserves == \A r \in Records:
 Fault="none" /\ ReferenceInvariant /\ Drop(r) => ReferenceInvariant'
BY SMT DEF Drop, ReferenceInvariant, TypeOK, ReferenceSafety, Representation, Keys, Phases, ForRecord
THEOREM ExpirePreserves == \A k \in Keys:
 Fault="none" /\ ReferenceInvariant /\ Expire(k) => ReferenceInvariant'
BY SMT DEF Expire, ReferenceInvariant, TypeOK, ReferenceSafety, Representation, Keys, Phases, ForRecord
THEOREM ProtectPreserves == \A r \in Records:
 ReferenceInvariant /\ Protect(r) => ReferenceInvariant'
BY SMT DEF Protect, ReferenceInvariant, TypeOK, ReferenceSafety, Representation, Keys, Phases, ForRecord
THEOREM ReleasePreserves == \A r \in Records:
 ReferenceInvariant /\ Release(r) => ReferenceInvariant'
BY SMT DEF Release, ReferenceInvariant, TypeOK, ReferenceSafety, Representation, Keys, Phases, ForRecord
THEOREM SettlePreserves == \A r \in Records:
 ReferenceInvariant /\ Settle(r) => ReferenceInvariant'
BY SMT DEF Settle, ReferenceInvariant, TypeOK, ReferenceSafety, Representation, Keys, Phases, ForRecord
THEOREM OutcomeAgePreserves == \A r \in Records:
 ReferenceInvariant /\ AgeOutcome(r) => ReferenceInvariant'
BY SMT DEF AgeOutcome, ReferenceInvariant, TypeOK, ReferenceSafety, Representation, Keys, Phases, ForRecord
THEOREM RecordAgePreserves == \A r \in Records:
 ReferenceInvariant /\ AgeRecord(r) => ReferenceInvariant'
BY SMT DEF AgeRecord, ReferenceInvariant, TypeOK, ReferenceSafety, Representation, Keys, Phases, ForRecord
THEOREM ReceiptAgePreserves == \A k \in Keys:
 ReferenceInvariant /\ AgeReceipt(k) => ReferenceInvariant'
BY SMT DEF AgeReceipt, ReferenceInvariant, TypeOK, ReferenceSafety, Representation, Keys, Phases, ForRecord
THEOREM NextPreserves == Fault="none" /\ ReferenceInvariant /\ Next => ReferenceInvariant'
BY CompactPreserves, DropPreserves, ExpirePreserves, ProtectPreserves, ReleasePreserves, SettlePreserves, OutcomeAgePreserves, RecordAgePreserves, ReceiptAgePreserves, SMT DEF Next
StrongInvariant == Fault="none" /\ ReferenceInvariant
THEOREM StrongInit == Fault="none" /\ Init => StrongInvariant
BY Initialization, SMT DEF StrongInvariant
THEOREM StrongStep == StrongInvariant /\ [Next]_vars => StrongInvariant'
BY NextPreserves, SMT DEF StrongInvariant, vars, ReferenceInvariant, TypeOK, ReferenceSafety, Representation, Keys, Phases, ForRecord
THEOREM ReferenceProtocolSafety == Fault="none" /\ ReferenceSpec => []ReferenceSafety
BY StrongInit, StrongStep, PTL DEF ReferenceSpec, StrongInvariant, ReferenceInvariant
=====================================================================
