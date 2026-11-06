----------------- MODULE GroupRetirementProof -----------------
EXTENDS GroupRetirement, TLAPS
\* These are selected parameterized transition obligations, not a checked
\* inductive proof of the entire model or a refinement of Go/SQL.
THEOREM CurrentOwnerRequired == Fault="none" /\ RetireRaw => prepared=generation
BY SMT DEF RetireRaw
THEOREM CurrentPeriodRequired == Fault="none" /\ RetireRaw => eligible
BY SMT DEF RetireRaw
THEOREM CurrentConsumerRequired == Fault="none" /\ RetireRaw => members \subseteq consumed
BY SMT DEF RetireRaw
THEOREM CurrentCustodyRequired == Fault="none" /\ RetireRaw => members \subseteq archived
BY SMT DEF RetireRaw
THEOREM SettledDerivedRequired == Fault="none" /\ RetireDerived => members \subseteq settled
BY SMT DEF RetireDerived
THEOREM OtherOwnerSurvivesRelease == \A o,p \in Owners,m \in Members:
 Fault="none" /\ TypeOK /\ o#p /\ Release(o,m) => refs'[p]=refs[p]
BY Parameters, SMT DEF Release, TypeOK
THEOREM LateRawProtectionRequiresExistingCopy == \A o \in RawOwners,m \in Members:
 rawRetired /\ Protect(o,m) => m \in rawCopies
BY SMT DEF Protect
THEOREM PhysicalCollectionWaitsForReaders == Fault="none" /\ Collect => readers=0
BY SMT DEF Collect
THEOREM SealedPublicationRefused == \A m \in Members:
 Fault="none" /\ closed => ~Publish(m)
BY SMT DEF Publish
================================================================
