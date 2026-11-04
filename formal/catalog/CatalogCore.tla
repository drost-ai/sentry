--------------------------- MODULE CatalogCore ---------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Records, MaxGeneration, Fault
ASSUME Parameters == /\ Records # {}
       /\ MaxGeneration \in Nat
       /\ Fault \in {"none", "delete_unprocessed", "delete_claimed", "claim_deleting", "stale_owner", "prune_ahead", "duplicate_position"}

VARIABLES staged, committed, processed, claims, holds, preserved,
          authorized, gone, acknowledged, position, head, checkpoint,
          floor, owner, staleEffect
vars == <<staged, committed, processed, claims, holds, preserved,
          authorized, gone, acknowledged, position, head, checkpoint,
          floor, owner, staleEffect>>

TypeOK == /\ staged \subseteq Records
          /\ committed \subseteq Records
          /\ processed \subseteq Records
          /\ claims \subseteq Records
          /\ holds \subseteq Records
          /\ preserved \subseteq Records
          /\ authorized \subseteq Records
          /\ gone \subseteq Records
          /\ acknowledged \subseteq Records
          /\ position \in [Records -> Nat]
          /\ head \in Nat /\ checkpoint \in Nat /\ floor \in Nat
          /\ owner \in 0..MaxGeneration
          /\ staleEffect \in BOOLEAN

Init == /\ staged = {} /\ committed = {} /\ processed = {}
        /\ claims = {} /\ holds = {} /\ preserved = {}
        /\ authorized = {} /\ gone = {} /\ acknowledged = {}
        /\ position = [e \in Records |-> 0]
        /\ head = 0 /\ checkpoint = 0 /\ floor = 0
        /\ owner = 0 /\ staleEffect = FALSE

Fenced(g) == (g = owner) \/ (Fault = "stale_owner")
MarkFence(g) == staleEffect' = (staleEffect \/ (g # owner))

Stage(e, g) == /\ Fenced(g) /\ e \notin committed /\ e \notin staged
               /\ staged' = staged \cup {e} /\ MarkFence(g)
               /\ UNCHANGED <<committed, processed, claims, holds, preserved,
                    authorized, gone, acknowledged, position, head,
                    checkpoint, floor, owner>>

CollectStage(e, g) == /\ Fenced(g) /\ e \in staged \ committed
                     /\ staged' = staged \ {e} /\ MarkFence(g)
                     /\ UNCHANGED <<committed, processed, claims, holds, preserved,
                          authorized, gone, acknowledged, position, head,
                          checkpoint, floor, owner>>

Publish(e, g) == /\ Fenced(g) /\ e \in staged \ committed
                 /\ committed' = committed \cup {e}
                 /\ position' = [position EXCEPT ![e] = IF Fault = "duplicate_position" THEN 1 ELSE head + 1]
                 /\ head' = head + 1 /\ MarkFence(g)
                 /\ UNCHANGED <<staged, processed, claims, holds, preserved,
                      authorized, gone, acknowledged, checkpoint, floor, owner>>

Acknowledge(e) == /\ e \in committed \ acknowledged
                  /\ acknowledged' = acknowledged \cup {e}
                  /\ UNCHANGED <<staged, committed, processed, claims, holds, preserved,
                       authorized, gone, position, head, checkpoint, floor, owner, staleEffect>>

Detect(e, g) == /\ Fenced(g) /\ e \in committed \ processed
                /\ position[e] = checkpoint + 1
                /\ (e \notin gone \/ e \in preserved)
                /\ processed' = processed \cup {e}
                /\ checkpoint' = checkpoint + 1 /\ MarkFence(g)
                /\ UNCHANGED <<staged, committed, claims, holds, preserved,
                     authorized, gone, acknowledged, position, head, floor, owner>>

Claim(e, g) == /\ Fenced(g) /\ e \in committed \ claims
               /\ ((e \notin authorized /\ e \notin gone) \/ e \in preserved \/ Fault = "claim_deleting")
               /\ claims' = claims \cup {e} /\ MarkFence(g)
               /\ UNCHANGED <<staged, committed, processed, holds, preserved,
                    authorized, gone, acknowledged, position, head, checkpoint, floor, owner>>

Hold(e, g) == /\ Fenced(g) /\ e \in committed \ holds
              /\ ((e \notin authorized /\ e \notin gone) \/ e \in preserved)
              /\ holds' = holds \cup {e} /\ MarkFence(g)
              /\ UNCHANGED <<staged, committed, processed, claims, preserved,
                   authorized, gone, acknowledged, position, head, checkpoint, floor, owner>>

VerifyPreserved(e, g) == /\ Fenced(g) /\ e \in (claims \cup holds) \ preserved
                         /\ e \in staged \ gone
                         /\ preserved' = preserved \cup {e} /\ MarkFence(g)
                         /\ UNCHANGED <<staged, committed, processed, claims, holds,
                              authorized, gone, acknowledged, position, head, checkpoint, floor, owner>>

ReleaseClaim(e, g) == /\ Fenced(g) /\ e \in claims
                      /\ claims' = claims \ {e} /\ MarkFence(g)
                      /\ UNCHANGED <<staged, committed, processed, holds, preserved,
                           authorized, gone, acknowledged, position, head, checkpoint, floor, owner>>
ReleaseHold(e, g) == /\ Fenced(g) /\ e \in holds
                     /\ holds' = holds \ {e} /\ MarkFence(g)
                     /\ UNCHANGED <<staged, committed, processed, claims, preserved,
                          authorized, gone, acknowledged, position, head, checkpoint, floor, owner>>

AuthorizeDelete(e, g) == /\ Fenced(g) /\ e \in committed \ authorized
                         /\ ((e \in processed) \/ Fault = "delete_unprocessed")
                         /\ ((e \notin claims /\ e \notin holds) \/ Fault = "delete_claimed")
                         /\ authorized' = authorized \cup {e} /\ MarkFence(g)
                         /\ UNCHANGED <<staged, committed, processed, claims, holds, preserved,
                              gone, acknowledged, position, head, checkpoint, floor, owner>>

\* A physical deletion can finish after its authorizing worker became stale.
\* It only removes the already-authorized original; it is not a catalog commit.
ExecuteDelete(e) == /\ e \in authorized \ gone
                    /\ gone' = gone \cup {e}
                    /\ UNCHANGED <<staged, committed, processed, claims, holds, preserved,
                         authorized, acknowledged, position, head, checkpoint, floor, owner, staleEffect>>

Prune(n, g) == /\ Fenced(g) /\ n \in (floor + 1)..head
               /\ ((n <= checkpoint) \/ Fault = "prune_ahead")
               /\ floor' = n /\ MarkFence(g)
               /\ UNCHANGED <<staged, committed, processed, claims, holds, preserved,
                    authorized, gone, acknowledged, position, head, checkpoint, owner>>

ReplaceOwner == /\ owner < MaxGeneration /\ owner' = owner + 1
                 /\ UNCHANGED <<staged, committed, processed, claims, holds, preserved,
                      authorized, gone, acknowledged, position, head, checkpoint, floor, staleEffect>>

RecordStep(e, g) == Stage(e,g) \/ CollectStage(e,g) \/ Publish(e,g) \/ Detect(e,g)
                   \/ Claim(e,g) \/ Hold(e,g) \/ VerifyPreserved(e,g)
                   \/ ReleaseClaim(e,g) \/ ReleaseHold(e,g) \/ AuthorizeDelete(e,g)
Next == (\E e \in Records, g \in 0..owner: RecordStep(e,g))
        \/ (\E e \in Records: Acknowledge(e) \/ ExecuteDelete(e))
        \/ (\E n \in (floor+1)..head, g \in 0..owner: Prune(n,g))
        \/ ReplaceOwner
Spec == Init /\ [][Next]_vars

JournalOrder == /\ \A e \in committed: position[e] \in 1..head
                /\ \A a,b \in committed: position[a] = position[b] => a = b
                /\ \A n \in 1..head: \E e \in committed: position[e] = n
                /\ \A e \in Records \ committed: position[e] = 0
CheckpointPrefix == /\ checkpoint <= head /\ floor <= checkpoint
                    /\ processed = {e \in committed: position[e] <= checkpoint}
Custody == /\ committed \subseteq staged
           /\ processed \subseteq committed
           /\ claims \cup holds \cup preserved \subseteq committed
           /\ authorized \subseteq processed
           /\ gone \subseteq authorized
           /\ acknowledged \subseteq committed
           /\ (claims \cup holds) \cap authorized \subseteq preserved
           /\ ~staleEffect

InductiveInvariant == TypeOK /\ JournalOrder /\ CheckpointPrefix /\ Custody
DetectorInputSafe == \A e \in committed \ processed: e \in staged \ gone
PreservationSafe == \A e \in claims \cup holds: e \in (staged \ gone) \cup preserved
Safety == /\ DetectorInputSafe /\ PreservationSafe
          /\ gone \subseteq authorized /\ acknowledged \subseteq committed
          /\ floor <= checkpoint /\ ~staleEffect /\ JournalOrder

\* Progress is checked separately, under an explicit fair-detector assumption.
FairDetection == WF_vars(\E e \in Records: Detect(e, owner))
DetectionProgress == \A e \in Records: (e \in committed) ~> (e \in processed)
LiveSpec == Spec /\ FairDetection
===========================================================================
