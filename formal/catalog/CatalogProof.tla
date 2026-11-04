------------------------- MODULE CatalogProof -------------------------
EXTENDS CatalogCore, TLAPS

THEOREM Initialization == Init => InductiveInvariant
BY Parameters, SMT DEF Init, InductiveInvariant, TypeOK, JournalOrder, CheckpointPrefix, Custody

THEOREM StagePreserves ==
  \A e \in Records, g \in 0..owner:
    Fault = "none" /\ InductiveInvariant /\ Stage(e,g) => InductiveInvariant'
BY Parameters, SMT DEF Stage, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM CollectStagePreserves ==
  \A e \in Records, g \in 0..owner:
    Fault = "none" /\ InductiveInvariant /\ CollectStage(e,g) => InductiveInvariant'
BY Parameters, SMT DEF CollectStage, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM PublishPreserves ==
  ASSUME NEW e \in Records, NEW g \in 0..owner,
         Fault = "none", InductiveInvariant, Publish(e,g)
  PROVE InductiveInvariant'
<1>1. TypeOK'
  BY Parameters, SMT DEF Publish, TypeOK, InductiveInvariant, Fenced, MarkFence
<1>2. JournalOrder'
  <2>1. \A r \in committed': position'[r] \in 1..head'
    BY SMT DEF Publish, InductiveInvariant, TypeOK, JournalOrder
  <2>2. \A a,b \in committed': position'[a] = position'[b] => a = b
    BY SMT DEF Publish, InductiveInvariant, TypeOK, JournalOrder
  <2>3. \A n \in 1..head': \E r \in committed': position'[r] = n
    <3>1. ASSUME NEW n \in 1..head'
          PROVE \E r \in committed': position'[r] = n
      <4>1. CASE n = head'
        <5>1. e \in committed' /\ position'[e] = n
          BY <4>1, SMT DEF Publish, InductiveInvariant, TypeOK
        <5> QED BY <5>1, SMT
      <4>2. CASE n # head'
        <5>1. n \in 1..head
          BY <4>2, SMT DEF Publish, InductiveInvariant, TypeOK
        <5>2. PICK r \in committed: position[r] = n
          BY <5>1 DEF InductiveInvariant, JournalOrder
        <5>3. r # e
          BY <5>2, SMT DEF Publish
        <5>4. r \in committed' /\ position'[r] = n
          BY <5>2, <5>3, SMT DEF Publish, InductiveInvariant, TypeOK
        <5> QED BY <5>4, SMT
      <4> QED BY <4>1, <4>2, SMT
    <3> QED BY <3>1
  <2>4. \A r \in Records \ committed': position'[r] = 0
    BY SMT DEF Publish, InductiveInvariant, TypeOK, JournalOrder
  <2> QED BY <2>1, <2>2, <2>3, <2>4 DEF JournalOrder
<1>3. CheckpointPrefix'
  BY SMT DEF Publish, InductiveInvariant, TypeOK, JournalOrder, CheckpointPrefix
<1>4. Custody'
  BY SMT DEF Publish, InductiveInvariant, Custody, Fenced, MarkFence
<1> QED BY <1>1, <1>2, <1>3, <1>4 DEF InductiveInvariant

THEOREM DetectPreserves ==
  \A e \in Records, g \in 0..owner:
    Fault = "none" /\ InductiveInvariant /\ Detect(e,g) => InductiveInvariant'
BY Parameters, SMT DEF Detect, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM ClaimPreserves ==
  \A e \in Records, g \in 0..owner:
    Fault = "none" /\ InductiveInvariant /\ Claim(e,g) => InductiveInvariant'
BY Parameters, SMT DEF Claim, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM HoldPreserves ==
  \A e \in Records, g \in 0..owner:
    Fault = "none" /\ InductiveInvariant /\ Hold(e,g) => InductiveInvariant'
BY Parameters, SMT DEF Hold, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM VerifyPreservedPreserves ==
  \A e \in Records, g \in 0..owner:
    Fault = "none" /\ InductiveInvariant /\ VerifyPreserved(e,g) => InductiveInvariant'
BY Parameters, SMT DEF VerifyPreserved, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM ReleaseClaimPreserves ==
  \A e \in Records, g \in 0..owner:
    Fault = "none" /\ InductiveInvariant /\ ReleaseClaim(e,g) => InductiveInvariant'
BY Parameters, SMT DEF ReleaseClaim, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM ReleaseHoldPreserves ==
  \A e \in Records, g \in 0..owner:
    Fault = "none" /\ InductiveInvariant /\ ReleaseHold(e,g) => InductiveInvariant'
BY Parameters, SMT DEF ReleaseHold, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM AuthorizeDeletePreserves ==
  \A e \in Records, g \in 0..owner:
    Fault = "none" /\ InductiveInvariant /\ AuthorizeDelete(e,g) => InductiveInvariant'
BY Parameters, SMT DEF AuthorizeDelete, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM AcknowledgePreserves ==
  \A e \in Records:
    Fault = "none" /\ InductiveInvariant /\ Acknowledge(e) => InductiveInvariant'
BY Parameters, SMT DEF Acknowledge, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM ExecuteDeletePreserves ==
  \A e \in Records:
    Fault = "none" /\ InductiveInvariant /\ ExecuteDelete(e) => InductiveInvariant'
BY Parameters, SMT DEF ExecuteDelete, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM PrunePreserves ==
  \A n \in Nat, g \in 0..owner:
    Fault = "none" /\ InductiveInvariant /\ Prune(n,g) => InductiveInvariant'
BY Parameters, SMT DEF Prune, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM OwnerPreserves ==
    Fault = "none" /\ InductiveInvariant /\ ReplaceOwner => InductiveInvariant'
BY Parameters, SMT DEF ReplaceOwner, TypeOK, JournalOrder, CheckpointPrefix, Custody, InductiveInvariant, Fenced, MarkFence

THEOREM InvariantImpliesSafety == InductiveInvariant => Safety
BY Parameters, SMT DEF InductiveInvariant, TypeOK, JournalOrder, CheckpointPrefix, Custody,
           Safety, DetectorInputSafe, PreservationSafe

THEOREM EveryStepPreserves ==
    Fault = "none" /\ InductiveInvariant /\ Next => InductiveInvariant'
BY StagePreserves, CollectStagePreserves, PublishPreserves, DetectPreserves,
   ClaimPreserves, HoldPreserves, VerifyPreservedPreserves, ReleaseClaimPreserves,
   ReleaseHoldPreserves, AuthorizeDeletePreserves, AcknowledgePreserves,
   ExecuteDeletePreserves, PrunePreserves, OwnerPreserves, SMT
   DEF Next, RecordStep, InductiveInvariant, TypeOK

THEOREM StutterPreserves ==
    InductiveInvariant /\ UNCHANGED vars => InductiveInvariant'
BY SMT DEF vars, InductiveInvariant, TypeOK, JournalOrder, CheckpointPrefix, Custody

THEOREM InductiveStep ==
    Fault = "none" /\ InductiveInvariant /\ [Next]_vars => InductiveInvariant'
BY EveryStepPreserves, StutterPreserves, SMT

StrongInvariant == Fault = "none" /\ InductiveInvariant

THEOREM SafeInitialization == Fault = "none" /\ Init => StrongInvariant
BY Initialization, SMT DEF StrongInvariant

THEOREM StrongStep == StrongInvariant /\ [Next]_vars => StrongInvariant'
BY InductiveStep, SMT DEF StrongInvariant

THEOREM CoreSafety == Fault = "none" /\ Spec => []Safety
BY SafeInitialization, StrongStep, InvariantImpliesSafety, PTL
   DEF Spec, StrongInvariant

THEOREM CountersMonotonic ==
  TypeOK /\ Next => head' >= head /\ owner' >= owner
BY SMT DEF TypeOK, Next, RecordStep, Stage, CollectStage, Publish, Detect,
   Claim, Hold, VerifyPreserved, ReleaseClaim, ReleaseHold, AuthorizeDelete,
   Acknowledge, ExecuteDelete, Prune, ReplaceOwner

======================================================================
