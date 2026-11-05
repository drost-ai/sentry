-------------------- MODULE PreparedPublication --------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Records, MaxGeneration, MaxHistory, MaxHead, Fault
ASSUME Parameters == /\ Records # {} /\ IsFiniteSet(Records)
                     /\ MaxGeneration \in Nat /\ MaxHistory \in Nat
                     /\ MaxHead \in Nat /\ MaxHead >= Cardinality(Records)
                     /\ Fault \in {"none", "owner", "history", "authority", "cancel",
                                    "early_visible", "missing_event", "duplicate_position",
                                    "abort_receipt", "prepared_protection"}
\* One record per preparation domain, all for one hot target. Atomic batching
\* is a separate implementation-composition obligation. Immutable bytes and
\* content binding are abstract. No physical GC, crypto, filesystem or runtime
\* deadline proof is claimed. Retirement here changes logical visibility only.
Phases == {"empty", "reserved", "staged", "cancelled", "published", "retired"}


VARIABLES phase, owner, history, capturedOwner, capturedHistory, durable, cancelled, committed, visible, retired, acknowledged, position, eventPosition, head, authority, held, consumed, settled, pendingRetire, retireHistory, preparedEligible, staleEffect

vars == <<phase, owner, history, capturedOwner, capturedHistory, durable, cancelled, committed, visible, retired, acknowledged, position, eventPosition, head, authority, held, consumed, settled, pendingRetire, retireHistory, preparedEligible, staleEffect>>

Init == /\ phase = [r \in Records |-> "empty"]
        /\ owner = [r \in Records |-> 0]
        /\ history = 0
        /\ capturedOwner = [r \in Records |-> 0]
        /\ capturedHistory = [r \in Records |-> 0]
        /\ durable = {}
        /\ cancelled = {}
        /\ committed = {}
        /\ visible = {}
        /\ retired = {}
        /\ acknowledged = {}
        /\ position = [r \in Records |-> 0]
        /\ eventPosition = [r \in Records |-> 0]
        /\ head = 0
        /\ authority = TRUE
        /\ held = {}
        /\ consumed = {}
        /\ settled = {}
        /\ pendingRetire = {}
        /\ retireHistory = [r \in Records |-> 0]
        /\ preparedEligible = [r \in Records |-> FALSE]
        /\ staleEffect = FALSE

Reserve(r) == /\ phase[r] = "empty"
    /\ phase' = ([phase EXCEPT ![r] = "reserved"])
    /\ capturedOwner' = ([capturedOwner EXCEPT ![r] = owner[r]])
    /\ capturedHistory' = ([capturedHistory EXCEPT ![r] = history])
    /\ UNCHANGED <<owner, history, durable, cancelled, committed, visible, retired, acknowledged, position, eventPosition, head, authority, held, consumed, settled, pendingRetire, retireHistory, preparedEligible, staleEffect>>

Stage(r) == /\ phase[r] \in {"reserved","cancelled"} /\ r \notin durable
    /\ durable' = (durable \cup {r})
    /\ phase' = (IF phase[r] = "reserved" THEN [phase EXCEPT ![r] = "staged"] ELSE phase)
    /\ visible' = (IF Fault = "early_visible" THEN visible \cup {r} ELSE visible)
    /\ UNCHANGED <<owner, history, capturedOwner, capturedHistory, cancelled, committed, retired, acknowledged, position, eventPosition, head, authority, held, consumed, settled, pendingRetire, retireHistory, preparedEligible, staleEffect>>

Publish(r) == /\ (phase[r] = "staged" \/ (Fault = "cancel" /\ phase[r] = "cancelled"))
    /\ r \in durable /\ head < MaxHead
    /\ (capturedOwner[r] = owner[r] \/ Fault = "owner")
    /\ (capturedHistory[r] = history \/ Fault = "history")
    /\ (authority \/ Fault = "authority")
    /\ phase' = ([phase EXCEPT ![r] = "published"])
    /\ committed' = (committed \cup {r})
    /\ visible' = (visible \cup {r})
    /\ head' = (head+1)
    /\ position' = ([position EXCEPT ![r] = IF Fault = "duplicate_position" THEN 1 ELSE head+1])
    /\ eventPosition' = (IF Fault = "missing_event" THEN eventPosition ELSE [eventPosition EXCEPT ![r] = IF Fault = "duplicate_position" THEN 1 ELSE head+1])
    /\ staleEffect' = (staleEffect \/ capturedOwner[r] # owner[r] \/ capturedHistory[r] # history \/ ~authority)
    /\ UNCHANGED <<owner, history, capturedOwner, capturedHistory, durable, cancelled, retired, acknowledged, authority, held, consumed, settled, pendingRetire, retireHistory, preparedEligible>>

Acknowledge(r) == /\ r \in committed \ acknowledged
    /\ acknowledged' = (acknowledged \cup {r})
    /\ UNCHANGED <<phase, owner, history, capturedOwner, capturedHistory, durable, cancelled, committed, visible, retired, position, eventPosition, head, authority, held, consumed, settled, pendingRetire, retireHistory, preparedEligible, staleEffect>>

Cancel(r) == /\ phase[r] \in {"reserved","staged"}
    /\ phase' = ([phase EXCEPT ![r] = "cancelled"])
    /\ cancelled' = (cancelled \cup {r})
    /\ UNCHANGED <<owner, history, capturedOwner, capturedHistory, durable, committed, visible, retired, acknowledged, position, eventPosition, head, authority, held, consumed, settled, pendingRetire, retireHistory, preparedEligible, staleEffect>>

AbortAttempt(r) == /\ phase[r] = "staged"
    /\ phase' = ([phase EXCEPT ![r] = "cancelled"])
    /\ cancelled' = (cancelled \cup {r})
    /\ acknowledged' = (IF Fault = "abort_receipt" THEN acknowledged \cup {r} ELSE acknowledged)
    /\ UNCHANGED <<owner, history, capturedOwner, capturedHistory, durable, committed, visible, retired, position, eventPosition, head, authority, held, consumed, settled, pendingRetire, retireHistory, preparedEligible, staleEffect>>

Replace(r) == /\ owner[r] < MaxGeneration
    /\ owner' = ([owner EXCEPT ![r] = @+1])
    /\ UNCHANGED <<phase, history, capturedOwner, capturedHistory, durable, cancelled, committed, visible, retired, acknowledged, position, eventPosition, head, authority, held, consumed, settled, pendingRetire, retireHistory, preparedEligible, staleEffect>>

Restore == /\ history < MaxHistory
    /\ history' = (history+1)
    /\ UNCHANGED <<phase, owner, capturedOwner, capturedHistory, durable, cancelled, committed, visible, retired, acknowledged, position, eventPosition, head, authority, held, consumed, settled, pendingRetire, retireHistory, preparedEligible, staleEffect>>

Revoke == /\ authority
    /\ authority' = (FALSE)
    /\ UNCHANGED <<phase, owner, history, capturedOwner, capturedHistory, durable, cancelled, committed, visible, retired, acknowledged, position, eventPosition, head, held, consumed, settled, pendingRetire, retireHistory, preparedEligible, staleEffect>>

Hold(r) == /\ r \in visible \ held
    /\ held' = (held \cup {r})
    /\ UNCHANGED <<phase, owner, history, capturedOwner, capturedHistory, durable, cancelled, committed, visible, retired, acknowledged, position, eventPosition, head, authority, consumed, settled, pendingRetire, retireHistory, preparedEligible, staleEffect>>

Consume(r) == /\ r \in committed \ consumed
    /\ consumed' = (consumed \cup {r})
    /\ UNCHANGED <<phase, owner, history, capturedOwner, capturedHistory, durable, cancelled, committed, visible, retired, acknowledged, position, eventPosition, head, authority, held, settled, pendingRetire, retireHistory, preparedEligible, staleEffect>>

Settle(r) == /\ r \in committed \ settled
    /\ settled' = (settled \cup {r})
    /\ UNCHANGED <<phase, owner, history, capturedOwner, capturedHistory, durable, cancelled, committed, visible, retired, acknowledged, position, eventPosition, head, authority, held, consumed, pendingRetire, retireHistory, preparedEligible, staleEffect>>

Eligible(r) == r \in visible /\ r \notin held /\ r \in consumed /\ r \in settled

BeginRetire(r) == /\ r \in visible \ pendingRetire
    /\ pendingRetire' = (pendingRetire \cup {r})
    /\ retireHistory' = ([retireHistory EXCEPT ![r] = history])
    /\ preparedEligible' = ([preparedEligible EXCEPT ![r] = Eligible(r)])
    /\ UNCHANGED <<phase, owner, history, capturedOwner, capturedHistory, durable, cancelled, committed, visible, retired, acknowledged, position, eventPosition, head, authority, held, consumed, settled, staleEffect>>

Retire(r) == /\ r \in pendingRetire /\ retireHistory[r] = history
    /\ (IF Fault = "prepared_protection" THEN preparedEligible[r] ELSE Eligible(r))
    /\ phase' = ([phase EXCEPT ![r] = "retired"])
    /\ retired' = (retired \cup {r})
    /\ visible' = (visible \ {r})
    /\ pendingRetire' = (pendingRetire \ {r})
    /\ UNCHANGED <<owner, history, capturedOwner, capturedHistory, durable, cancelled, committed, acknowledged, position, eventPosition, head, authority, held, consumed, settled, retireHistory, preparedEligible, staleEffect>>

RecordStep(r) == Reserve(r) \/ Stage(r) \/ Publish(r) \/ Acknowledge(r) \/ Cancel(r)
                 \/ AbortAttempt(r) \/ Replace(r) \/ Hold(r) \/ Consume(r) \/ Settle(r)
                 \/ BeginRetire(r) \/ Retire(r)
Next == Restore \/ Revoke \/ (\E r \in Records: RecordStep(r))
PublicationSpec == Init /\ [][Next]_vars
TypeOK == /\ phase \in [Records -> Phases] /\ owner \in [Records -> 0..MaxGeneration]
          /\ history \in 0..MaxHistory /\ capturedOwner \in [Records -> 0..MaxGeneration]
          /\ capturedHistory \in [Records -> 0..MaxHistory]
          /\ durable \subseteq Records
          /\ cancelled \subseteq Records
          /\ committed \subseteq Records
          /\ visible \subseteq Records
          /\ retired \subseteq Records
          /\ acknowledged \subseteq Records
          /\ held \subseteq Records
          /\ consumed \subseteq Records
          /\ settled \subseteq Records
          /\ pendingRetire \subseteq Records
          /\ position \in [Records -> 0..MaxHead] /\ eventPosition \in [Records -> 0..MaxHead]
          /\ head \in 0..MaxHead /\ authority \in BOOLEAN /\ staleEffect \in BOOLEAN
          /\ retireHistory \in [Records -> 0..MaxHistory] /\ preparedEligible \in [Records -> BOOLEAN]
Representation == /\ \A r \in Records: (r \in committed) <=> (phase[r] \in {"published","retired"})
                  /\ \A r \in Records: (r \in retired) <=> (phase[r] = "retired")
                  /\ \A r \in Records: (r \in cancelled) <=> (phase[r] = "cancelled")
                  /\ \A r \in Records: phase[r] = "staged" => r \in durable
                  /\ \A r \in Records: position[r] <= head
PublicationSafety == /\ committed \subseteq durable /\ acknowledged \subseteq committed
                     /\ visible = committed \ retired /\ cancelled \cap committed = {}
                     /\ retired \subseteq consumed \cap settled /\ retired \cap held = {}
                     /\ ~staleEffect /\ position = eventPosition
                     /\ \A r \in Records: (position[r] > 0) <=> r \in committed
                     /\ \A a,b \in committed: position[a] = position[b] => a=b
PublicationInvariant == TypeOK /\ Representation /\ PublicationSafety
NoOverlapWitness == Cardinality({r \in Records: phase[r] = "staged"}) < 2
NoPublishedWitness == committed = {}
NoRetiredWitness == retired = {}
=====================================================================
