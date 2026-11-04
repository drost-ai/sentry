---------------------- MODULE BoundedConformance ----------------------
EXTENDS BoundedSettlement, BoundedTraceData, Sequences
VARIABLE pc
traceVars == <<vars,pc>>
TraceInit == Init /\ pc = 1
Operation(x) ==
 CASE x.op = "submit" ->
        /\ Submit(x.source,x.request_history,x.key,x.through,x.fingerprint)
        /\ result' = x.result
        /\ x.receipt_floor = (IF result' \in {"accepted","duplicate"} THEN reply'.key ELSE 0)
   [] x.op = "legacy" -> LegacyAdvance(x.through)
   [] x.op = "snapshot" -> Snapshot
   [] x.op = "restore" -> Restore
   [] x.op = "restart" -> UNCHANGED vars
   [] OTHER -> FALSE
TraceNext ==
 \/ /\ pc <= Len(Trace)
    /\ LET x == Trace[pc] IN
         /\ Operation(x)
         /\ floor' = x.floor /\ history' = x.history
         /\ lastKind' = x.last_kind /\ lastKey' = x.last_key
         /\ lastFingerprint' = x.last_fingerprint
    /\ pc' = pc + 1
 \/ /\ pc = Len(Trace)+1 /\ UNCHANGED traceVars
TraceType == pc \in 1..(Len(Trace)+1)
TraceSpec == TraceInit /\ [][TraceNext]_traceVars
=====================================================================
