---------------------------- MODULE ArchiveReaders ----------------------------
EXTENDS Naturals, FiniteSets, TLC
CONSTANTS Readers, IgnorePin, IgnoreOlder, IgnoreBackup, IgnoreRetirement
VARIABLES epoch, boundary, phase, readers, backup, backupBound, retired, exists
vars == <<epoch,boundary,phase,readers,backup,backupBound,retired,exists>>
Init == /\ epoch = 0 /\ boundary = 0 /\ phase = "idle"
        /\ readers = [r \in Readers |-> [open |-> FALSE, epoch |-> 0, bound |-> FALSE]]
        /\ backup = FALSE /\ backupBound = FALSE /\ retired = FALSE /\ exists = TRUE
Open(r) == /\ ~readers[r].open
           /\ readers' = [readers EXCEPT ![r] = [open |-> TRUE, epoch |-> epoch,
                         bound |-> (exists /\ (~retired \/ IgnoreRetirement))]]
           /\ UNCHANGED <<epoch,boundary,phase,backup,backupBound,retired,exists>>
Close(r) == /\ readers[r].open /\ readers' = [readers EXCEPT ![r].open = FALSE]
            /\ UNCHANGED <<epoch,boundary,phase,backup,backupBound,retired,exists>>
OpenBackup == /\ ~backup /\ (phase = "idle" \/ IgnoreBackup)
              /\ backup' = TRUE /\ backupBound' = exists /\ UNCHANGED <<epoch,boundary,phase,readers,retired,exists>>
CloseBackup == /\ backup /\ backup' = FALSE /\ backupBound' = FALSE
               /\ UNCHANGED <<epoch,boundary,phase,readers,retired,exists>>
Retire == /\ ~retired /\ retired' = TRUE
          /\ UNCHANGED <<epoch,boundary,phase,readers,backup,backupBound,exists>>
Begin == /\ phase = "idle" /\ epoch < 2 /\ retired /\ (~backup \/ IgnoreBackup)
         /\ boundary' = epoch /\ epoch' = epoch + 1 /\ phase' = "waiting"
         /\ UNCHANGED <<readers,backup,backupBound,retired,exists>>
Earlier(r) == readers[r].open /\
              (IF IgnoreOlder THEN readers[r].epoch = boundary ELSE readers[r].epoch <= boundary)
Drain == /\ phase = "waiting" /\ (IgnorePin \/ ~\E r \in Readers: Earlier(r))
         /\ phase' = "effect" /\ UNCHANGED <<epoch,boundary,readers,backup,backupBound,retired,exists>>
Cancel == /\ phase = "waiting" /\ phase' = "idle"
          /\ UNCHANGED <<epoch,boundary,readers,backup,backupBound,retired,exists>>
Delete == /\ phase = "effect" /\ exists /\ exists' = FALSE
          /\ UNCHANGED <<epoch,boundary,phase,readers,backup,backupBound,retired>>
End == /\ phase = "effect" /\ phase' = "idle"
       /\ UNCHANGED <<epoch,boundary,readers,backup,backupBound,retired,exists>>
Next == (\E r \in Readers: Open(r) \/ Close(r)) \/ OpenBackup \/ CloseBackup
        \/ Retire \/ Begin \/ Drain \/ Cancel \/ Delete \/ End \/ UNCHANGED vars
TypeOK == /\ epoch \in 0..2 /\ boundary \in 0..2
          /\ phase \in {"idle","waiting","effect"}
          /\ retired \in BOOLEAN /\ exists \in BOOLEAN /\ backup \in BOOLEAN /\ backupBound \in BOOLEAN
          /\ readers \in [Readers -> [open: BOOLEAN, epoch: 0..2, bound: BOOLEAN]]
Invariant == /\ TypeOK
             /\ (\A r \in Readers: (readers[r].open /\ readers[r].bound) => exists)
             /\ ((backup /\ backupBound) => exists)
Spec == Init /\ [][Next]_vars
=============================================================================
