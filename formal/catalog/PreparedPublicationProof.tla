---------------- MODULE PreparedPublicationProof ----------------

EXTENDS PreparedPublication, TLAPS

THEOREM Initialization == Init => PublicationInvariant
BY Parameters, SMT DEF Init, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM ReservePreserves == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ Reserve(r) => PublicationInvariant'
BY Parameters, SMT DEF Reserve, Eligible, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM StagePreserves == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ Stage(r) => PublicationInvariant'
BY Parameters, SMT DEF Stage, Eligible, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM PublishFresh ==
 ASSUME NEW r \in Records, Fault="none", PublicationInvariant, Publish(r)
 PROVE r \notin committed /\ (\A old \in committed: position[old] < head+1)
 <1>1. r \notin committed
   BY SMT DEF Publish, PublicationInvariant, Representation
 <1>2. \A old \in committed: position[old] < head+1
   <2>1. TAKE old \in committed
   <2>2. old \in Records
     BY <2>1, SMT DEF PublicationInvariant, TypeOK
   <2>3. position[old] <= head
     BY <2>2 DEF PublicationInvariant, Representation
   <2>4. position[old] \in Nat /\ head \in Nat
     BY <2>2, Parameters, SMT DEF PublicationInvariant, TypeOK, Parameters
   <2> QED BY <2>3, <2>4, SMT
 <1> QED BY <1>1, <1>2

THEOREM PublishTypes == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ Publish(r) => TypeOK'
BY Parameters, SMT DEF Publish, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM PublishRepresentation ==
 ASSUME NEW r \in Records, Fault="none", PublicationInvariant, Publish(r)
 PROVE Representation'
 <1>1. r \notin committed
   BY PublishFresh
 <1>2. \A q \in Records: (q \in committed') <=> (phase'[q] \in {"published","retired"})
   BY <1>1, Parameters, SMT DEF Publish, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases
 <1>3. \A q \in Records: (q \in retired') <=> (phase'[q] = "retired")
   BY <1>1, Parameters, SMT DEF Publish, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases
 <1>4. \A q \in Records: (q \in cancelled') <=> (phase'[q] = "cancelled")
   BY <1>1, Parameters, SMT DEF Publish, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases
 <1>5. \A q \in Records: phase'[q] = "staged" => q \in durable'
   BY Parameters, SMT DEF Publish, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases
 <1>6. \A q \in Records: position'[q] <= head'
   BY PublishFresh, Parameters, SMT DEF Publish, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases
 <1> QED BY <1>2, <1>3, <1>4, <1>5, <1>6 DEF Representation

THEOREM PublishSafety == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ Publish(r) => PublicationSafety'
BY PublishFresh, SMT DEF Publish, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM PublishPreserves == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ Publish(r) => PublicationInvariant'
BY PublishTypes, PublishRepresentation, PublishSafety DEF PublicationInvariant

THEOREM AcknowledgePreserves == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ Acknowledge(r) => PublicationInvariant'
BY Parameters, SMT DEF Acknowledge, Eligible, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM CancelPreserves == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ Cancel(r) => PublicationInvariant'
BY Parameters, SMT DEF Cancel, Eligible, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM AbortAttemptPreserves == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ AbortAttempt(r) => PublicationInvariant'
BY Parameters, SMT DEF AbortAttempt, Eligible, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM ReplacePreserves == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ Replace(r) => PublicationInvariant'
BY Parameters, SMT DEF Replace, Eligible, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM HoldPreserves == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ Hold(r) => PublicationInvariant'
BY Parameters, SMT DEF Hold, Eligible, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM ConsumePreserves == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ Consume(r) => PublicationInvariant'
BY Parameters, SMT DEF Consume, Eligible, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM SettlePreserves == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ Settle(r) => PublicationInvariant'
BY Parameters, SMT DEF Settle, Eligible, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM BeginRetirePreserves == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ BeginRetire(r) => PublicationInvariant'
BY Parameters, SMT DEF BeginRetire, Eligible, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM RetirePreserves == \A r \in Records:
 Fault="none" /\ PublicationInvariant /\ Retire(r) => PublicationInvariant'
BY Parameters, SMT DEF Retire, Eligible, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM RestorePreserves ==
 Fault="none" /\ PublicationInvariant /\ Restore => PublicationInvariant'
BY Parameters, SMT DEF Restore, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM RevokePreserves ==
 Fault="none" /\ PublicationInvariant /\ Revoke => PublicationInvariant'
BY Parameters, SMT DEF Revoke, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM NextPreserves == Fault="none" /\ PublicationInvariant /\ Next => PublicationInvariant'
BY ReservePreserves, StagePreserves, PublishPreserves, AcknowledgePreserves, CancelPreserves, AbortAttemptPreserves, ReplacePreserves, HoldPreserves, ConsumePreserves, SettlePreserves, BeginRetirePreserves, RetirePreserves, RestorePreserves, RevokePreserves, SMT DEF Next, RecordStep

StrongInvariant == Fault="none" /\ PublicationInvariant

THEOREM StrongInit == Fault="none" /\ Init => StrongInvariant
BY Initialization, SMT DEF StrongInvariant

THEOREM StrongStep == StrongInvariant /\ [Next]_vars => StrongInvariant'
BY NextPreserves, SMT DEF StrongInvariant, vars, PublicationInvariant, TypeOK, Representation, PublicationSafety, Phases

THEOREM PublicationProtocolSafety == Fault="none" /\ PublicationSpec => []PublicationSafety
BY StrongInit, StrongStep, PTL DEF PublicationSpec, StrongInvariant, PublicationInvariant

=================================================================
