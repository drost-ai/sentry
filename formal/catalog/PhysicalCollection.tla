---------------------- MODULE PhysicalCollection ----------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Versions, InitialLive, MaxReaders, MaxHistory, Fault
ASSUME Parameters == /\ Versions # {} /\ IsFiniteSet(Versions) /\ InitialLive \subseteq Versions
                     /\ MaxReaders \in Nat /\ MaxReaders > 0 /\ MaxHistory \in Nat
                     /\ Fault \in {"none","read_pin","stage_pin","protection","wrong_version",
                                    "no_intent","false_complete","reap_live","restore_delete","restore_stage"}
\* One immutable version per bounded batch. Live means at least one current
\* binding needs its bytes. Eligibility/authorization and exact content identity
\* are supplied by the publication/retirement protocols. Read counts represent
\* admitted live-evidence reads. Recovery reads may conservatively pin more.
\* Crash ends synchronous LOCAL I/O, but durable pins/intents survive. This is
\* not a claim that process death cancels a remote-provider request.
Phases == {"live","staging","ready","cancelled","retired","authorized","collected"}


VARIABLES phase, available, readers, readPins, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased

vars == <<phase, available, readers, readPins, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

Init == /\ phase = [v \in Versions |-> IF v \in InitialLive THEN "live" ELSE "staging"]
        /\ available = InitialLive
        /\ readers = [v \in Versions |-> 0]
        /\ readPins = [v \in Versions |-> 0]
        /\ writers = Versions \ InitialLive
        /\ stagePins = Versions \ InitialLive
        /\ collectors = {}
        /\ held = {}
        /\ history = 0
        /\ writerHistory = [v \in Versions |-> 0]
        /\ deleteHistory = [v \in Versions |-> 0]
        /\ quiescing = FALSE
        /\ authorized = {}
        /\ erased = {}

BeginRead(o) == /\ ~quiescing /\ phase[o]="live" /\ o \in available /\ readPins[o]<MaxReaders
    /\ readers' = ([readers EXCEPT ![o] = @+1])
    /\ readPins' = ([readPins EXCEPT ![o] = @+1])
    /\ UNCHANGED <<phase, available, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

EndRead(o) == /\ readers[o]>0
    /\ readers' = ([readers EXCEPT ![o] = @-1])
    /\ readPins' = ([readPins EXCEPT ![o] = @-1])
    /\ UNCHANGED <<phase, available, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

WriteStage(o) == /\ o \in writers /\ o \notin available
    /\ available' = (available \cup {o})
    /\ UNCHANGED <<phase, readers, readPins, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

EndStage(o) == /\ o \in writers /\ o \in available
    /\ writers' = (writers \ {o})
    /\ stagePins' = (stagePins \ {o})
    /\ phase' = (IF phase[o]="staging" THEN [phase EXCEPT ![o] = "ready"] ELSE phase)
    /\ UNCHANGED <<available, readers, readPins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

Cancel(o) == /\ ~quiescing /\ phase[o] \in {"staging","ready"}
    /\ phase' = ([phase EXCEPT ![o] = "cancelled"])
    /\ UNCHANGED <<available, readers, readPins, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

Publish(o) == /\ ~quiescing /\ phase[o]="ready" /\ o \in available /\ writerHistory[o]=history
    /\ phase' = ([phase EXCEPT ![o] = "live"])
    /\ UNCHANGED <<available, readers, readPins, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

Retire(o) == /\ ~quiescing /\ phase[o]="live" /\ o \notin held
    /\ phase' = ([phase EXCEPT ![o] = "retired"])
    /\ UNCHANGED <<available, readers, readPins, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

Protect(o) == /\ ~quiescing /\ phase[o] \in {"live","retired"} /\ o \in available /\ o \notin held
    /\ held' = (held \cup {o})
    /\ UNCHANGED <<phase, available, readers, readPins, writers, stagePins, collectors, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

Release(o) == /\ o \in held
    /\ held' = (held \ {o})
    /\ UNCHANGED <<phase, available, readers, readPins, writers, stagePins, collectors, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

Authorize(o) == /\ ~quiescing /\ phase[o] \in {"retired","cancelled","authorized"} /\ o \notin collectors
    /\ (readPins[o]=0 \/ Fault="read_pin") /\ (o \notin stagePins \/ Fault="stage_pin")
    /\ (o \notin held \/ Fault="protection")
    /\ phase' = ([phase EXCEPT ![o] = "authorized"])
    /\ authorized' = (authorized \cup {o})
    /\ collectors' = (collectors \cup {o})
    /\ deleteHistory' = ([deleteHistory EXCEPT ![o] = history])
    /\ UNCHANGED <<available, readers, readPins, writers, stagePins, held, history, writerHistory, quiescing, erased>>

Victim(o) == IF Fault="wrong_version" /\ Cardinality(Versions)>1 THEN CHOOSE v \in Versions: v#o ELSE o

Execute(o) == /\ o \in collectors /\ phase[o]="authorized"
    /\ available' = (available \ {Victim(o)})
    /\ erased' = (erased \cup {Victim(o)})
    /\ UNCHANGED <<phase, readers, readPins, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized>>

UnsafeErase(o) == /\ Fault="no_intent" /\ phase[o]="retired" /\ o \in available
    /\ available' = (available \ {o})
    /\ erased' = (erased \cup {o})
    /\ UNCHANGED <<phase, readers, readPins, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized>>

Complete(o) == /\ o \in collectors /\ phase[o]="authorized" /\ (o \notin available \/ Fault="false_complete")
    /\ phase' = ([phase EXCEPT ![o] = "collected"])
    /\ collectors' = (collectors \ {o})
    /\ UNCHANGED <<available, readers, readPins, writers, stagePins, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

RecoverReaders(o) == /\ readPins[o]>0 /\ (readers[o]=0 \/ Fault="reap_live")
    /\ readPins' = ([readPins EXCEPT ![o] = 0])
    /\ UNCHANGED <<phase, available, readers, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

RecoverStage(o) == /\ o \in stagePins /\ o \notin writers
    /\ stagePins' = (stagePins \ {o})
    /\ UNCHANGED <<phase, available, readers, readPins, writers, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

Quiesce == /\ ~quiescing
    /\ quiescing' = (TRUE)
    /\ UNCHANGED <<phase, available, readers, readPins, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, authorized, erased>>

Fence == /\ quiescing /\ history<MaxHistory /\ (\A o \in Versions: readers[o]=0)
    /\ (writers={} \/ Fault="restore_stage") /\ (collectors={} \/ Fault="restore_delete")
    /\ history' = (history+1)
    /\ quiescing' = (FALSE)
    /\ UNCHANGED <<phase, available, readers, readPins, writers, stagePins, collectors, held, writerHistory, deleteHistory, authorized, erased>>

CancelQuiesce == /\ quiescing
    /\ quiescing' = (FALSE)
    /\ UNCHANGED <<phase, available, readers, readPins, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, authorized, erased>>

Crash == /\ history<MaxHistory
    /\ history' = (history+1)
    /\ readers' = ([v \in Versions |-> 0])
    /\ writers' = ({})
    /\ collectors' = ({})
    /\ quiescing' = (FALSE)
    /\ UNCHANGED <<phase, available, readPins, stagePins, held, writerHistory, deleteHistory, authorized, erased>>

EndReadUnreleased(o) == /\ readers[o]>0
    /\ readers' = [readers EXCEPT ![o] = @-1]
    /\ UNCHANGED <<phase, available, readPins, writers, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

EndStageUnreleased(o) == /\ o \in writers /\ o \in available
    /\ writers' = writers \ {o}
    /\ phase' = (IF phase[o]="staging" THEN [phase EXCEPT ![o]="ready"] ELSE phase)
    /\ UNCHANGED <<available, readers, readPins, stagePins, collectors, held, history, writerHistory, deleteHistory, quiescing, authorized, erased>>

ObjectStep(o) == EndReadUnreleased(o) \/ EndStageUnreleased(o) \/ BeginRead(o) \/ EndRead(o) \/ WriteStage(o) \/ EndStage(o) \/ Cancel(o)
                 \/ Publish(o) \/ Retire(o) \/ Protect(o) \/ Release(o) \/ Authorize(o)
                 \/ Execute(o) \/ UnsafeErase(o) \/ Complete(o) \/ RecoverReaders(o) \/ RecoverStage(o)
Next == Quiesce \/ Fence \/ CancelQuiesce \/ Crash \/ (\E o \in Versions: ObjectStep(o))
CollectionSpec == Init /\ [][Next]_vars
TypeOK == /\ phase \in [Versions -> Phases] /\ available \subseteq Versions
          /\ readers \in [Versions -> 0..MaxReaders] /\ readPins \in [Versions -> 0..MaxReaders]
          /\ writers \subseteq Versions /\ stagePins \subseteq Versions
          /\ collectors \subseteq Versions /\ held \subseteq Versions
          /\ authorized \subseteq Versions /\ erased \subseteq Versions
          /\ history \in 0..MaxHistory /\ quiescing \in BOOLEAN
          /\ writerHistory \in [Versions -> 0..MaxHistory] /\ deleteHistory \in [Versions -> 0..MaxHistory]
Representation == /\ writers \subseteq stagePins
                  /\ \A o \in Versions: readers[o] <= readPins[o]
                  /\ \A o \in collectors: phase[o]="authorized" /\ deleteHistory[o]=history
                  /\ \A o \in writers: writerHistory[o]=history
                  /\ \A o \in Versions: phase[o] \in {"authorized","collected"} =>
                       o \in authorized /\ readPins[o]=0 /\ o \notin stagePins /\ o \notin held
CollectionSafety == /\ \A o \in Versions: (phase[o]="live" \/ readers[o]>0 \/ o \in held) => o \in available
                    /\ \A o \in Versions: phase[o]="collected" => o \notin available
                    /\ erased \subseteq authorized
CollectionInvariant == TypeOK /\ Representation /\ CollectionSafety
NoCollectedWitness == \A o \in Versions: phase[o] # "collected"
NoReadRetirementWitness == \A o \in Versions: ~(phase[o]="retired" /\ readers[o]>0)
NoRecoveredWitness == ~(history>0 /\ (\E o \in Versions: phase[o]="collected"))
=====================================================================
