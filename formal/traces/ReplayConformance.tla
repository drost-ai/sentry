---------------------- MODULE ReplayConformance ----------------------
EXTENDS ReplayHistory, ReplayTraceData, Sequences
VARIABLE pc
traceVars == <<vars,pc>>
TraceInit == Init /\ pc = 1

Submission(x) ==
 \/ /\ x.result = "accepted" /\ Submit(x.seq,x.value)
 \/ /\ x.result = "duplicate" /\ rows[x.seq] = x.value /\ UNCHANGED vars
 \/ /\ x.result = "identity_conflict" /\ rows[x.seq] # None
    /\ rows[x.seq] # x.value /\ UNCHANGED vars
 \/ /\ x.result = "replay_below_floor" /\ rows[x.seq] = None
    /\ x.seq <= floor /\ UNCHANGED vars

Settlement(x) ==
 \/ /\ x.result = "accepted" /\ x.receipt_floor = pending.body.through
    /\ AcceptSettlement
 \/ /\ x.result = "duplicate" /\ x.receipt_floor = pending.body.through
    /\ (Duplicate \/ (pending.body.through = floor /\ pending.body.missing = {} /\ AcceptSettlement))
 \/ /\ x.result = "idempotency_conflict" /\ pending # None
    /\ keys[pending.key] # None /\ keys[pending.key] # pending.body
    /\ RejectOrLoseRequest
 \/ /\ x.result = "conflict/stale_incarnation" /\ pending # None
    /\ pending.history # history /\ RejectOrLoseRequest
 \/ /\ x.result = "conflict/epoch_unregistered" /\ pending # None
    /\ pending.actor # Owner /\ RejectOrLoseRequest
 \/ /\ x.result = "conflict/settlement_incomplete" /\ pending # None
    /\ pending.body.missing # {s \in (floor+1)..pending.body.through: ever[s] = None}
    /\ RejectOrLoseRequest

Operation(x) ==
 CASE x.op = "submit" -> Submission(x)
   [] x.op = "prepare" -> /\ x.request_history = history
      /\ Prepare(x.actor,x.key,[through |-> x.through, missing |-> x.missing, fingerprint |-> x.fingerprint])
   [] x.op = "settle" -> Settlement(x)
   [] x.op = "snapshot" -> Backup
   [] x.op = "restore" -> Restore
   [] x.op = "restart" -> UNCHANGED vars
   [] OTHER -> FALSE

TraceNext ==
 \/ /\ pc <= Len(Trace)
    /\ LET x == Trace[pc] IN
         /\ Operation(x)
         /\ rows' = x.rows /\ absent' = x.absent
         /\ floor' = x.floor /\ history' = x.history
    /\ pc' = pc + 1
 \/ /\ pc = Len(Trace)+1 /\ UNCHANGED traceVars
TraceType == pc \in 1..(Len(Trace)+1)
TraceSpec == TraceInit /\ [][TraceNext]_traceVars
=====================================================================
