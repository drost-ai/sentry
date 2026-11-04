------------------------- MODULE CatalogLanes -------------------------
EXTENDS CatalogCore
CONSTANTS NoRecord, LaneFault
ASSUME LaneParameters == /\ NoRecord \notin Records
                         /\ LaneFault \in {"none", "trust_prepared_delete", "ack_aborted_publish"}
Lanes == {"ingest", "control", "retention"}
Allowed == [l \in Lanes |-> CASE l = "ingest" -> {"stage", "publish"}
                              [] l = "control" -> {"detect", "claim", "release"}
                              [] OTHER -> {"authorize", "prune"}]
Ops == UNION {Allowed[l]: l \in Lanes}
VARIABLES active, request, operation, capturedOwner, pruneTo, preparedEligible
lanevars == <<active, request, operation, capturedOwner, pruneTo, preparedEligible>>
allvars == <<vars, lanevars>>

LaneType == /\ active \subseteq Lanes
            /\ request \in [Lanes -> Records \cup {NoRecord}]
            /\ operation \in [Lanes -> Ops \cup {"idle"}]
            /\ capturedOwner \in [Lanes -> 0..owner]
            /\ pruneTo \in [Lanes -> 0..head]
            /\ preparedEligible \in [Lanes -> BOOLEAN]
            /\ \A l \in Lanes:
                 IF l \in active THEN request[l] \in Records /\ operation[l] \in Allowed[l]
                 ELSE request[l] = NoRecord /\ operation[l] = "idle"

LaneInit == /\ Init /\ active = {}
            /\ request = [l \in Lanes |-> NoRecord]
            /\ operation = [l \in Lanes |-> "idle"]
            /\ capturedOwner = [l \in Lanes |-> 0]
            /\ pruneTo = [l \in Lanes |-> 0]
            /\ preparedEligible = [l \in Lanes |-> FALSE]

Ready(op,e) == CASE op = "stage" -> e \notin staged /\ e \notin committed
                   [] op = "publish" -> e \in staged \ committed
                   [] op = "detect" -> e \in committed \ processed /\ position[e] = checkpoint+1
                   [] op = "claim" -> e \in committed \ claims /\ e \notin authorized /\ e \notin gone
                   [] op = "release" -> e \in claims
                   [] op = "authorize" -> e \in committed \ authorized /\ e \in processed /\ e \notin claims /\ e \notin holds
                   [] op = "prune" -> checkpoint > floor
                   [] OTHER -> FALSE

Begin(l,e,op) == /\ l \notin active /\ op \in Allowed[l] /\ Ready(op,e)
                /\ active' = active \cup {l}
                /\ request' = [request EXCEPT ![l] = e]
                /\ operation' = [operation EXCEPT ![l] = op]
                /\ capturedOwner' = [capturedOwner EXCEPT ![l] = owner]
                /\ pruneTo' = [pruneTo EXCEPT ![l] = checkpoint]
                /\ preparedEligible' = [preparedEligible EXCEPT ![l] = Ready("authorize",e)]
                /\ UNCHANGED vars

Clear(l) == /\ active' = active \ {l}
            /\ request' = [request EXCEPT ![l] = NoRecord]
            /\ operation' = [operation EXCEPT ![l] = "idle"]
            /\ capturedOwner' = [capturedOwner EXCEPT ![l] = 0]
            /\ pruneTo' = [pruneTo EXCEPT ![l] = 0]
            /\ preparedEligible' = [preparedEligible EXCEPT ![l] = FALSE]

\* Mutation only: a prepared eligibility decision is incorrectly reused
\* after another lane accepted a preservation claim.
UnsafePreparedDelete(l) == /\ Fenced(capturedOwner[l]) /\ preparedEligible[l]
                           /\ request[l] \in committed \ authorized
                           /\ authorized' = authorized \cup {request[l]}
                           /\ MarkFence(capturedOwner[l])
                           /\ UNCHANGED <<staged, committed, processed, claims, holds, preserved,
                                gone, acknowledged, position, head, checkpoint, floor, owner>>

Perform(l) == LET e == request[l]
                 g == capturedOwner[l]
              IN CASE operation[l] = "stage" -> Stage(e,g)
                   [] operation[l] = "publish" -> Publish(e,g)
                   [] operation[l] = "detect" -> Detect(e,g)
                   [] operation[l] = "claim" -> Claim(e,g)
                   [] operation[l] = "release" -> ReleaseClaim(e,g)
                   [] operation[l] = "authorize" -> IF LaneFault = "trust_prepared_delete"
                                                       THEN UnsafePreparedDelete(l)
                                                       ELSE AuthorizeDelete(e,g)
                   [] operation[l] = "prune" -> Prune(pruneTo[l],g)
                   [] OTHER -> FALSE

Commit(l) == /\ l \in active /\ Perform(l) /\ Clear(l)
Abort(l) == /\ l \in active /\ Clear(l)
            /\ IF LaneFault = "ack_aborted_publish" /\ operation[l] = "publish"
               THEN /\ acknowledged' = acknowledged \cup {request[l]}
                    /\ UNCHANGED <<staged, committed, processed, claims, holds, preserved,
                         authorized, gone, position, head, checkpoint, floor, owner, staleEffect>>
               ELSE UNCHANGED vars

Crash == /\ active # {} /\ active' = {}
         /\ request' = [l \in Lanes |-> NoRecord]
         /\ operation' = [l \in Lanes |-> "idle"]
         /\ capturedOwner' = [l \in Lanes |-> 0]
         /\ pruneTo' = [l \in Lanes |-> 0]
         /\ preparedEligible' = [l \in Lanes |-> FALSE]
         /\ UNCHANGED vars

Outside == /\ (ReplaceOwner \/ (\E e \in Records: Acknowledge(e) \/ ExecuteDelete(e)))
           /\ UNCHANGED lanevars
LaneNext == (\E l \in Lanes: \E e \in Records, op \in Allowed[l]: Begin(l,e,op))
            \/ (\E l \in Lanes: Commit(l) \/ Abort(l)) \/ Crash \/ Outside
LaneSpec == LaneInit /\ [][LaneNext]_allvars
LaneInvariant == InductiveInvariant /\ LaneType
LaneSafety == Safety /\ LaneType
NoOverlapWitness == active # Lanes
NoPublicationWitness == committed = {}
NoDeletionWitness == gone = {}
NoClaimWitness == claims = {}
=======================================================================
