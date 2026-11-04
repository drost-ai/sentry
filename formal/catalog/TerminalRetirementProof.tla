------------------ MODULE TerminalRetirementProof ------------------
EXTENDS TerminalRetirement, TLAPS

\* Structural equivalence of the fused update and all three ordinary updates.
\* Intermediate receipts and work telemetry are intentionally not observable
\* once their promised horizons have elapsed. No interleaving is asserted.
THEOREM Fusion == TypeOK =>
 DirectRep(rep) = ExpireRep(DropRep(CompressRep(rep)))
BY SMT DEF TypeOK, DirectRep, ExpireRep, DropRep, CompressRep

THEOREM Initialization == Init => TerminalInvariant
BY Parameters, SMT DEF Init, TerminalInvariant, TypeOK, RepresentationOK, TerminalSafety, Horizons
THEOREM CompressPreserves == Fault = "none" /\ TerminalInvariant /\ Compress => TerminalInvariant'
BY SMT DEF Compress, CompressRep, TerminalInvariant, TypeOK, RepresentationOK, TerminalSafety, Horizons
THEOREM DropPreserves == Fault = "none" /\ TerminalInvariant /\ Drop => TerminalInvariant'
BY SMT DEF Drop, DropRep, TerminalInvariant, TypeOK, RepresentationOK, TerminalSafety, Horizons
THEOREM ExpirePreserves == Fault = "none" /\ TerminalInvariant /\ Expire => TerminalInvariant'
BY SMT DEF Expire, ExpireRep, TerminalInvariant, TypeOK, RepresentationOK, TerminalSafety, Horizons
THEOREM DirectPreserves == Fault = "none" /\ TerminalInvariant /\ Direct => TerminalInvariant'
BY SMT DEF Direct, DirectRep, TerminalInvariant, TypeOK, RepresentationOK, TerminalSafety, Horizons
THEOREM ProtectPreserves == Fault = "none" /\ TerminalInvariant /\ Protect => TerminalInvariant'
BY SMT DEF Protect, TerminalInvariant, TypeOK, RepresentationOK, TerminalSafety, Horizons
THEOREM ReleasePreserves == Fault = "none" /\ TerminalInvariant /\ Release => TerminalInvariant'
BY SMT DEF Release, TerminalInvariant, TypeOK, RepresentationOK, TerminalSafety, Horizons
THEOREM SettlePreserves == Fault = "none" /\ TerminalInvariant /\ Settle => TerminalInvariant'
BY SMT DEF Settle, TerminalInvariant, TypeOK, RepresentationOK, TerminalSafety, Horizons
THEOREM AgePreserves == \A h \in Horizons:
 Fault = "none" /\ TerminalInvariant /\ Age(h) => TerminalInvariant'
BY SMT DEF Age, TerminalInvariant, TypeOK, RepresentationOK, TerminalSafety, Horizons
THEOREM NextPreserves == Fault = "none" /\ TerminalInvariant /\ Next => TerminalInvariant'
BY CompressPreserves, DropPreserves, ExpirePreserves, DirectPreserves, ProtectPreserves, ReleasePreserves, SettlePreserves, AgePreserves, SMT DEF Next
StrongInvariant == Fault = "none" /\ TerminalInvariant
THEOREM StrongInit == Fault = "none" /\ Init => StrongInvariant
BY Initialization, SMT DEF StrongInvariant
THEOREM StrongStep == StrongInvariant /\ [Next]_vars => StrongInvariant'
BY NextPreserves, SMT DEF StrongInvariant, vars, TerminalInvariant, TypeOK, RepresentationOK, TerminalSafety, Horizons
THEOREM TerminalRetirementSafety == Fault = "none" /\ TerminalSpec => []TerminalSafety
BY StrongInit, StrongStep, PTL DEF TerminalSpec, StrongInvariant, TerminalInvariant
=====================================================================
