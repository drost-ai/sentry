----------------------- MODULE ReplayHistoryProof -----------------------
EXTENDS ReplayHistory, TLAPS
THEOREM Initialization == Init => ReplayInvariant
BY Parameters, Sentinel, SMT DEF Init, EmptyRows, EmptyKeys, Seqs, TypeOK, Bodies, Requests, Consistent, HistorySafety, ReplayInvariant

THEOREM SubmitPreserves == \A s \in Seqs,v \in Values:
 Fault = "none" /\ ReplayInvariant /\ Submit(s,v) => ReplayInvariant'
BY Parameters, Sentinel, SMT DEF Submit, Seqs, TypeOK, Consistent, HistorySafety, ReplayInvariant

THEOREM CompactPreserves == \A s \in Seqs:
 Fault = "none" /\ ReplayInvariant /\ Compact(s) => ReplayInvariant'
BY Parameters, Sentinel, SMT DEF Compact, Seqs, TypeOK, Consistent, HistorySafety, ReplayInvariant

THEOREM PreparePreserves == \A a \in Principals,k \in Keys,b \in Bodies:
 Fault = "none" /\ ReplayInvariant /\ Prepare(a,k,b) => ReplayInvariant'
<1>1. ASSUME NEW a \in Principals, NEW k \in Keys, NEW b \in Bodies,
             Fault = "none", ReplayInvariant, Prepare(a,k,b)
      PROVE ReplayInvariant'
  <2>1. pending' \in Requests
    BY <1>1, SMT DEF Prepare, Requests, ReplayInvariant, TypeOK
  <2>2. TypeOK'
    BY <1>1, <2>1, SMT DEF Prepare, ReplayInvariant, TypeOK
  <2>3. QED
    BY <1>1, <2>2, SMT DEF Prepare, ReplayInvariant, HistorySafety
<1>2. QED BY <1>1

THEOREM AcceptPreserves == Fault = "none" /\ ReplayInvariant /\ AcceptSettlement => ReplayInvariant'
<1>1. ASSUME Fault = "none", ReplayInvariant, AcceptSettlement
      PROVE ReplayInvariant'
  <2>1. pending \in Requests
    BY <1>1, SMT DEF AcceptSettlement, ReplayInvariant, TypeOK
  <2>2. /\ pending.body \in Bodies /\ pending.key \in Keys
        /\ pending.body.through \in 0..MaxSeq /\ pending.body.missing \subseteq Seqs
    <3>1. /\ pending.body \in Bodies /\ pending.key \in Keys
      BY <2>1, SMT DEF Requests
    <3>2. /\ pending.body.through \in 0..MaxSeq /\ pending.body.missing \subseteq Seqs
      BY <3>1, Parameters, SMT DEF Bodies, Seqs
    <3>3. QED BY <3>1, <3>2
  <2>3. TypeOK'
    BY <1>1, <2>2, Parameters, Sentinel, SMT DEF AcceptSettlement, ReplayInvariant, TypeOK, Seqs
  <2>4. /\ keys' = firstKeys' /\ ~staleAccepted' /\ ~foreignAccepted'
    BY <1>1, <2>2, SMT DEF AcceptSettlement, ReplayInvariant, HistorySafety
  <2>5. Consistent(rows',ever',absent',floor')
    BY <1>1, <2>2, SMT DEF AcceptSettlement, ReplayInvariant, HistorySafety, TypeOK, Consistent, Seqs
  <2>6. Consistent(savedRows',savedEver',savedAbsent',savedFloor')
    BY <1>1, SMT DEF AcceptSettlement, ReplayInvariant
  <2>7. QED
    BY <2>3, <2>4, <2>5, <2>6 DEF ReplayInvariant, HistorySafety
<1>2. QED BY <1>1

THEOREM DuplicatePreserves == Fault = "none" /\ ReplayInvariant /\ Duplicate => ReplayInvariant'
BY Parameters, Sentinel, SMT DEF Duplicate, TypeOK, Consistent, HistorySafety, ReplayInvariant

THEOREM RejectPreserves == Fault = "none" /\ ReplayInvariant /\ RejectOrLoseRequest => ReplayInvariant'
BY Parameters, Sentinel, SMT DEF RejectOrLoseRequest, TypeOK, Consistent, HistorySafety, ReplayInvariant

THEOREM BackupPreserves == Fault = "none" /\ ReplayInvariant /\ Backup => ReplayInvariant'
BY Parameters, Sentinel, SMT DEF Backup, TypeOK, Consistent, HistorySafety, ReplayInvariant

THEOREM RestorePreserves == Fault = "none" /\ ReplayInvariant /\ Restore => ReplayInvariant'
BY Parameters, Sentinel, SMT DEF Restore, EmptyKeys, TypeOK, Consistent, HistorySafety, ReplayInvariant

THEOREM NextPreserves == Fault = "none" /\ ReplayInvariant /\ Next => ReplayInvariant'
BY SubmitPreserves, CompactPreserves, PreparePreserves, AcceptPreserves, DuplicatePreserves,
 RejectPreserves, BackupPreserves, RestorePreserves, SMT DEF Next, Compact, Seqs

StrongInvariant == Fault = "none" /\ ReplayInvariant
THEOREM StrongInit == Fault = "none" /\ Init => StrongInvariant
BY Initialization, SMT DEF StrongInvariant
THEOREM StrongStep == StrongInvariant /\ [Next]_vars => StrongInvariant'
BY NextPreserves, SMT DEF StrongInvariant, vars, TypeOK, Consistent, HistorySafety, ReplayInvariant
THEOREM ReplayHistorySafety == Fault = "none" /\ ReplaySpec => []HistorySafety
BY StrongInit, StrongStep, PTL DEF ReplaySpec, StrongInvariant, ReplayInvariant
=======================================================================
