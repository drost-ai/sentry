---------------------------- MODULE WriterAdmission ----------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC
CONSTANTS High, Ordinary, None, BadPreference, BadCancelLeak, BadFIFO, BadParallel
All == High \cup Ordinary
VARIABLES status, highQ, ordinaryQ, highArrived, ordinaryArrived,
          highIssued, ordinaryIssued, dropped, holder, highRun, waiting
vars == <<status,highQ,ordinaryQ,highArrived,ordinaryArrived,
          highIssued,ordinaryIssued,dropped,holder,highRun,waiting>>
SetOf(q) == {q[i] : i \in 1..Len(q)}
Remove(q,r) == SelectSeq(q,LAMBDA x: x # r)
Pick(q) == IF BadFIFO THEN q[Len(q)] ELSE Head(q)
Init == /\ status = [r \in All |-> "new"]
        /\ highQ = <<>> /\ ordinaryQ = <<>>
        /\ highArrived = <<>> /\ ordinaryArrived = <<>>
        /\ highIssued = <<>> /\ ordinaryIssued = <<>>
        /\ dropped = {} /\ holder = None /\ highRun = 0
        /\ waiting = [r \in Ordinary |-> 0]
RequestHigh(r) == /\ r \in High /\ status[r] = "new"
                  /\ status' = [status EXCEPT ![r] = "queued"]
                  /\ highQ' = Append(highQ,r)
                  /\ highArrived' = Append(highArrived,r)
                  /\ UNCHANGED <<ordinaryQ,ordinaryArrived,highIssued,
                                  ordinaryIssued,dropped,holder,highRun,waiting>>
RequestOrdinary(r) == /\ r \in Ordinary /\ status[r] = "new"
                      /\ status' = [status EXCEPT ![r] = "queued"]
                      /\ ordinaryQ' = Append(ordinaryQ,r)
                      /\ ordinaryArrived' = Append(ordinaryArrived,r)
                      /\ UNCHANGED <<highQ,highArrived,highIssued,
                                      ordinaryIssued,dropped,holder,highRun,waiting>>
GrantHigh == /\ holder = None \/ BadParallel
             /\ Len(highQ) > 0
             /\ Len(ordinaryQ) = 0 \/ highRun < 2 \/ BadPreference
             /\ LET r == Pick(highQ) IN
                /\ holder' = r
                /\ status' = [status EXCEPT ![r] = "granted"]
                /\ highQ' = Remove(highQ,r)
                /\ highIssued' = Append(highIssued,r)
             /\ highRun' = IF highRun < 2 THEN highRun+1 ELSE 2
             /\ waiting' = [r \in Ordinary |-> IF r \in SetOf(ordinaryQ)
                                                   THEN waiting[r]+1 ELSE waiting[r]]
             /\ UNCHANGED <<ordinaryQ,highArrived,ordinaryArrived,
                             ordinaryIssued,dropped>>
GrantOrdinary == /\ holder = None \/ BadParallel
                 /\ Len(ordinaryQ) > 0
                 /\ Len(highQ) = 0 \/ (highRun >= 2 /\ ~BadPreference)
                 /\ LET r == Pick(ordinaryQ) IN
                    /\ holder' = r
                    /\ status' = [status EXCEPT ![r] = "granted"]
                    /\ ordinaryQ' = Remove(ordinaryQ,r)
                    /\ ordinaryIssued' = Append(ordinaryIssued,r)
                 /\ highRun' = 0 /\ waiting' = [r \in Ordinary |-> 0]
                 /\ UNCHANGED <<highQ,highArrived,ordinaryArrived,highIssued,dropped>>
Start(r) == /\ r = holder /\ status[r] = "granted"
            /\ status' = [status EXCEPT ![r] = "running"]
            /\ UNCHANGED <<highQ,ordinaryQ,highArrived,ordinaryArrived,
                            highIssued,ordinaryIssued,dropped,holder,highRun,waiting>>
Finish(r) == /\ r = holder /\ status[r] = "running"
             /\ status' = [status EXCEPT ![r] = "done"] /\ holder' = None
             /\ highRun' = IF Len(highQ)+Len(ordinaryQ) = 0 THEN 0 ELSE highRun
             /\ UNCHANGED <<highQ,ordinaryQ,highArrived,ordinaryArrived,
                             highIssued,ordinaryIssued,dropped,waiting>>
CancelWaiting(r) == /\ status[r] \in {"new","queued"}
                    /\ status' = [status EXCEPT ![r] = "cancelled"]
                    /\ highQ' = Remove(highQ,r) /\ ordinaryQ' = Remove(ordinaryQ,r)
                    /\ dropped' = dropped \cup {r}
                    /\ UNCHANGED <<highArrived,ordinaryArrived,highIssued,
                                    ordinaryIssued,holder,highRun,waiting>>
CancelGranted(r) == /\ r = holder /\ status[r] = "granted"
                    /\ status' = [status EXCEPT ![r] = "cancelled"]
                    /\ holder' = IF BadCancelLeak THEN holder ELSE None
                    /\ highRun' = IF Len(highQ)+Len(ordinaryQ) = 0 THEN 0 ELSE highRun
                    /\ UNCHANGED <<highQ,ordinaryQ,highArrived,ordinaryArrived,
                                    highIssued,ordinaryIssued,dropped,waiting>>
Terminal == \A r \in All: status[r] \in {"done","cancelled"}
Next == (\E r \in All: RequestHigh(r) \/ RequestOrdinary(r) \/ Start(r)
                        \/ Finish(r) \/ CancelWaiting(r) \/ CancelGranted(r))
        \/ GrantHigh \/ GrantOrdinary \/ (Terminal /\ UNCHANGED vars)
Active == {r \in All: status[r] \in {"granted","running"}}
TypeOK == /\ status \in [All -> {"new","queued","granted","running","done","cancelled"}]
          /\ highQ \in Seq(High) /\ ordinaryQ \in Seq(Ordinary)
          /\ highArrived \in Seq(High) /\ ordinaryArrived \in Seq(Ordinary)
          /\ highIssued \in Seq(High) /\ ordinaryIssued \in Seq(Ordinary)
          /\ dropped \subseteq All /\ holder \in All \cup {None}
          /\ highRun \in 0..2 /\ waiting \in [Ordinary -> 0..3]
FIFO == /\ highIssued = SubSeq(SelectSeq(highArrived,LAMBDA r: r \notin dropped),1,Len(highIssued))
        /\ ordinaryIssued = SubSeq(SelectSeq(ordinaryArrived,LAMBDA r: r \notin dropped),1,Len(ordinaryIssued))
Invariant == /\ TypeOK /\ FIFO /\ Cardinality(Active) <= 1
             /\ (IF holder = None THEN Active = {} ELSE Active = {holder})
             /\ {r \in All: status[r] = "queued"} = SetOf(highQ) \cup SetOf(ordinaryQ)
             /\ Len(highQ) = Cardinality(SetOf(highQ))
             /\ Len(ordinaryQ) = Cardinality(SetOf(ordinaryQ))
             /\ \A r \in Ordinary: waiting[r] <= 2
Spec == Init /\ [][Next]_vars
=============================================================================
