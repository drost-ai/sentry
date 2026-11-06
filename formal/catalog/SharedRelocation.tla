--------------------- MODULE SharedRelocation ---------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Records, OldFile, NewFile, NoFile, Fault
ASSUME Parameters == /\ Records # {} /\ IsFiniteSet(Records)
 /\ OldFile#NewFile /\ OldFile#NoFile /\ NewFile#NoFile
 /\ Fault \in {"none","expired","read_pin","source_pin","stage_pin","history","no_intent","false_complete"}
Files == {OldFile,NewFile}
\* One serialized current relocation job. Exact immutable content, current
\* job/owner fencing and valid catalog snapshots come from publication/work
\* protocols. This model adds member rebinding and mixed-lifetime collection.
\* Files mean confirmed durable versions; filesystem crash barriers remain
\* explicit implementation assumptions, not a theorem about hardware.
VARIABLES live, held, loc, readers, present, contents, phase, members,
          history, preparedHistory, deleting, collected, moved, badHistory, authorized, erased
vars == <<live,held,loc,readers,present,contents,phase,members,
          history,preparedHistory,deleting,collected,moved,badHistory,authorized,erased>>
Init == /\ live=Records /\ held={} /\ loc=[r \in Records |-> OldFile]
 /\ readers=[r \in Records |-> NoFile] /\ present={OldFile}
 /\ contents=[f \in Files |-> IF f=OldFile THEN Records ELSE {}]
 /\ phase="idle" /\ members={} /\ history=0 /\ preparedHistory=0
 /\ deleting={} /\ collected={} /\ moved=FALSE /\ badHistory=FALSE
 /\ authorized={} /\ erased={}

Prepare == /\ phase="idle" /\ live # {}
 /\ phase'="copying" /\ members'=live /\ preparedHistory'=history
 /\ UNCHANGED <<live,held,loc,readers,present,contents,history,deleting,collected,moved,badHistory,authorized,erased>>
CopyReady == /\ phase="copying" /\ OldFile \in present
 /\ phase'="ready" /\ present'=present \cup {NewFile}
 /\ contents'=[contents EXCEPT ![NewFile]=members]
 /\ UNCHANGED <<live,held,loc,readers,members,history,preparedHistory,deleting,collected,moved,badHistory,authorized,erased>>
Publish == /\ phase="ready" /\ (preparedHistory=history \/ Fault="history")
 /\ NewFile \in present
 /\ loc'=[r \in Records |-> IF r \in members /\ (r \in live \/ Fault="expired") /\ loc[r] \in {OldFile,NoFile} THEN NewFile ELSE loc[r]]
 /\ phase'="published" /\ moved'=(moved \/ members \cap live # {})
 /\ badHistory'=(badHistory \/ preparedHistory#history)
 /\ UNCHANGED <<live,held,readers,present,contents,members,history,preparedHistory,deleting,collected,authorized,erased>>
Cancel == /\ phase="ready" /\ phase'="cancelled"
 /\ UNCHANGED <<live,held,loc,readers,present,contents,members,history,preparedHistory,deleting,collected,moved,badHistory,authorized,erased>>
Retire(r) == /\ r \in live \ held /\ live'=live \ {r}
 /\ loc'=[loc EXCEPT ![r]=NoFile]
 /\ UNCHANGED <<held,readers,present,contents,phase,members,history,preparedHistory,deleting,collected,moved,badHistory,authorized,erased>>
Protect(r) == /\ r \in live \ held /\ held'=held \cup {r}
 /\ UNCHANGED <<live,loc,readers,present,contents,phase,members,history,preparedHistory,deleting,collected,moved,badHistory,authorized,erased>>
Release(r) == /\ r \in held /\ held'=held \ {r}
 /\ UNCHANGED <<live,loc,readers,present,contents,phase,members,history,preparedHistory,deleting,collected,moved,badHistory,authorized,erased>>
BeginRead(r) == /\ r \in live /\ readers[r]=NoFile
 /\ readers'=[readers EXCEPT ![r]=loc[r]]
 /\ UNCHANGED <<live,held,loc,present,contents,phase,members,history,preparedHistory,deleting,collected,moved,badHistory,authorized,erased>>
EndRead(r) == /\ readers[r]#NoFile /\ readers'=[readers EXCEPT ![r]=NoFile]
 /\ UNCHANGED <<live,held,loc,present,contents,phase,members,history,preparedHistory,deleting,collected,moved,badHistory,authorized,erased>>
SourcePinned(f) == f=OldFile /\ phase="copying"
StagePinned(f) == f=NewFile /\ phase \in {"copying","ready"}
Needed(f) == \E r \in live: loc[r]=f
ReadPinned(f) == \E r \in Records: readers[r]=f
Authorize(f) == /\ f \in present \ deleting /\ ~Needed(f)
 /\ (~ReadPinned(f) \/ Fault="read_pin")
 /\ (~SourcePinned(f) \/ Fault="source_pin")
 /\ (~StagePinned(f) \/ Fault="stage_pin")
 /\ deleting'=deleting \cup {f} /\ authorized'=authorized \cup {f}
 /\ UNCHANGED <<live,held,loc,readers,present,contents,phase,members,history,preparedHistory,collected,moved,badHistory,erased>>
Delete(f) == /\ f \in deleting /\ present'=present \ {f} /\ erased'=erased \cup {f}
 /\ UNCHANGED <<live,held,loc,readers,contents,phase,members,history,preparedHistory,deleting,collected,moved,badHistory,authorized>>
Complete(f) == /\ f \in deleting /\ (f \notin present \/ Fault="false_complete")
 /\ collected'=collected \cup {f} /\ deleting'=deleting \ {f}
 /\ UNCHANGED <<live,held,loc,readers,present,contents,phase,members,history,preparedHistory,moved,badHistory,authorized,erased>>
UnsafeDelete(f) == /\ Fault="no_intent" /\ f \in present /\ ~Needed(f)
 /\ present'=present \ {f} /\ erased'=erased \cup {f} /\ collected'=collected \cup {f}
 /\ UNCHANGED <<live,held,loc,readers,contents,phase,members,history,preparedHistory,deleting,moved,badHistory,authorized>>
FenceHistory == /\ history=0 /\ phase#"copying" /\ deleting={}
 /\ (\A r \in Records: readers[r]=NoFile)
 /\ history'=1
 /\ UNCHANGED <<live,held,loc,readers,present,contents,phase,members,preparedHistory,deleting,collected,moved,badHistory,authorized,erased>>
Next == Prepare \/ CopyReady \/ Publish \/ Cancel \/ FenceHistory
 \/ (\E r \in Records: Retire(r) \/ Protect(r) \/ Release(r) \/ BeginRead(r) \/ EndRead(r))
 \/ (\E f \in Files: Authorize(f) \/ Delete(f) \/ Complete(f) \/ UnsafeDelete(f))
RelocationSpec == Init /\ [][Next]_vars
TypeOK == /\ live \subseteq Records /\ held \subseteq live
 /\ loc \in [Records -> Files \cup {NoFile}]
 /\ readers \in [Records -> Files \cup {NoFile}]
 /\ present \subseteq Files /\ contents \in [Files -> SUBSET Records]
 /\ phase \in {"idle","copying","ready","published","cancelled"}
 /\ members \subseteq Records /\ history \in 0..1 /\ preparedHistory \in 0..1
 /\ deleting \subseteq Files /\ collected \subseteq Files
 /\ moved \in BOOLEAN /\ badHistory \in BOOLEAN
 /\ authorized \subseteq Files /\ erased \subseteq Files
RelocationSafety == /\ live={r \in Records: loc[r]#NoFile}
 /\ (\A r \in live: loc[r] \in present /\ r \in contents[loc[r]])
 /\ (\A r \in Records: readers[r]#NoFile => readers[r] \in present /\ r \in contents[readers[r]])
 /\ (phase="copying" => OldFile \in present /\ members \subseteq contents[OldFile])
 /\ (phase="ready" => NewFile \in present /\ members \subseteq contents[NewFile])
 /\ collected \cap present={} /\ erased \subseteq authorized /\ ~badHistory
Representation == /\ deleting \subseteq authorized
 /\ contents[OldFile]=Records
 /\ (phase \in {"idle","copying"} => NewFile \notin (present \cup deleting \cup collected \cup authorized \cup erased))
 /\ (phase#"published" => \A r \in live: loc[r]=OldFile)
 /\ (phase \in {"copying","ready","cancelled","published"} => live \subseteq members)
 /\ (\A f \in deleting: ~Needed(f) /\ ~ReadPinned(f) /\ ~SourcePinned(f) /\ ~StagePinned(f))
 /\ (phase#"idle" => members \subseteq contents[OldFile])
 /\ (phase \in {"ready","published","cancelled"} => members \subseteq contents[NewFile])
RelocationInvariant == TypeOK /\ RelocationSafety /\ Representation
NoProtectedCompactionWitness == ~(moved /\ held # {} /\ Records \ live # {} /\ OldFile \in collected)
NoPinnedOldReadWitness == ~(phase="published" /\ \E r \in live: readers[r]=OldFile /\ loc[r]=NewFile)
====================================================================
