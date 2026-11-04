------------------------ MODULE RestoreBoundary ------------------------
EXTENDS Naturals
CONSTANTS Versions, Fault
ASSUME Parameters == /\ Versions # {}
                     /\ Fault \in {"none","unquiesced_restore","unchecked_restore"}
VARIABLES available, required, pending, backupRefs, hasBackup, restored
vars == <<available, required, pending, backupRefs, hasBackup, restored>>
Init == /\ available = Versions /\ required = Versions /\ pending = {}
        /\ backupRefs = {} /\ hasBackup = FALSE /\ restored = FALSE
TypeOK == /\ available \subseteq Versions /\ required \subseteq Versions
          /\ pending \subseteq Versions /\ backupRefs \subseteq Versions /\ hasBackup \in BOOLEAN /\ restored \in BOOLEAN
RestoreSafety == /\ required \subseteq available /\ pending \cap required = {}
RestoreInvariant == TypeOK /\ RestoreSafety

\* Each value is an exact immutable object version. A committed retirement
\* authorizes a later physical delete; changing catalog owners cannot undo it.
Authorize(v) == /\ v \in required /\ required' = required \ {v}
                /\ pending' = pending \cup {v}
                /\ UNCHANGED <<available,backupRefs,hasBackup,restored>>
Execute(v) == /\ v \in pending /\ available' = available \ {v}
              /\ pending' = pending \ {v}
              /\ UNCHANGED <<required,backupRefs,hasBackup,restored>>
Snapshot == /\ ~hasBackup /\ backupRefs' = required /\ hasBackup' = TRUE
            /\ UNCHANGED <<available,required,pending,restored>>
Restore == /\ hasBackup
           /\ (pending = {} \/ Fault = "unquiesced_restore")
           /\ (backupRefs \subseteq available \/ Fault = "unchecked_restore")
           /\ required' = backupRefs /\ restored' = TRUE
           /\ UNCHANGED <<available,pending,backupRefs,hasBackup>>
Next == (\E v \in Versions: Authorize(v) \/ Execute(v)) \/ Snapshot \/ Restore
RestoreSpec == Init /\ [][Next]_vars
NoRestoreWitness == ~(restored /\ hasBackup /\ required = backupRefs /\ available # Versions /\ required # {})
=======================================================================
