------------------------- MODULE ReplayHistory -------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS MaxSeq, MaxRestores, Values, Keys, Sources, Owner, None, Fault, Fingerprints
ASSUME Parameters == /\ MaxSeq \in Nat \ {0} /\ MaxRestores \in Nat
                     /\ Values # {} /\ Keys # {} /\ Fingerprints # {} /\ Owner \in Sources
                     /\ None \notin Values
                     /\ Fault \in {"none","replay_floor","rebind_key","old_restore","bad_absence","foreign_owner","rebind_record"}
Seqs == 1..MaxSeq
Bodies == [through: 1..MaxSeq, missing: SUBSET Seqs, fingerprint: Fingerprints]
Requests == [history: 0..MaxRestores, actor: Sources, key: Keys, body: Bodies]
ASSUME Sentinel == None \notin Bodies \cup Requests
EmptyRows == [s \in Seqs |-> None]
EmptyKeys == [k \in Keys |-> None]
VARIABLES history, rows, ever, absent, floor, keys, firstKeys, pending,
          backupReady, savedRows, savedEver, savedAbsent, savedFloor,
          staleAccepted, foreignAccepted
vars == <<history, rows, ever, absent, floor, keys, firstKeys, pending,
          backupReady, savedRows, savedEver, savedAbsent, savedFloor, staleAccepted, foreignAccepted>>
Init == /\ history = 0 /\ rows = EmptyRows /\ ever = EmptyRows
        /\ absent = {} /\ floor = 0 /\ keys = EmptyKeys /\ firstKeys = EmptyKeys
        /\ pending = None /\ backupReady = FALSE
        /\ savedRows = EmptyRows /\ savedEver = EmptyRows /\ savedAbsent = {} /\ savedFloor = 0
        /\ staleAccepted = FALSE /\ foreignAccepted = FALSE
TypeOK == /\ history \in 0..MaxRestores
          /\ rows \in [Seqs -> Values \cup {None}] /\ ever \in [Seqs -> Values \cup {None}]
          /\ absent \subseteq Seqs /\ floor \in 0..MaxSeq
          /\ keys \in [Keys -> Bodies \cup {None}] /\ firstKeys \in [Keys -> Bodies \cup {None}]
          /\ pending \in Requests \cup {None} /\ backupReady \in BOOLEAN
          /\ savedRows \in [Seqs -> Values \cup {None}] /\ savedEver \in [Seqs -> Values \cup {None}]
          /\ savedAbsent \subseteq Seqs /\ savedFloor \in 0..MaxSeq /\ staleAccepted \in BOOLEAN /\ foreignAccepted \in BOOLEAN
Consistent(r,e,a,f) == /\ \A s \in Seqs: r[s] # None => r[s] = e[s]
                       /\ \A s \in a: e[s] = None
                       /\ \A s \in 1..f: e[s] # None \/ s \in a
                       /\ a \subseteq 1..f
                       /\ \A s \in Seqs: s > f => r[s] = e[s]
HistorySafety == /\ Consistent(rows,ever,absent,floor)
                 /\ keys = firstKeys /\ ~staleAccepted /\ ~foreignAccepted
ReplayInvariant == /\ TypeOK /\ HistorySafety
                   /\ Consistent(savedRows,savedEver,savedAbsent,savedFloor)

\* One registered producer epoch. The authenticated target/producer binding chooses this epoch
\* for Owner; another source cannot settle it. Credentials of the same source
\* share its namespace. Other epochs compose by
\* disjoint identity, but that composition is not claimed by this model.
Submit(s,v) == /\ s \in Seqs /\ v \in Values /\ (rows[s] = None \/ Fault = "rebind_record")
               /\ (s > floor \/ Fault = "replay_floor")
               /\ rows' = [rows EXCEPT ![s] = v]
               /\ ever' = [ever EXCEPT ![s] = IF @ = None THEN v ELSE @]
               /\ UNCHANGED <<history,absent,floor,keys,firstKeys,pending,backupReady,
                               savedRows,savedEver,savedAbsent,savedFloor,staleAccepted,foreignAccepted>>
Compact(s) == /\ s \in 1..floor /\ rows[s] # None
              /\ rows' = [rows EXCEPT ![s] = None]
              /\ UNCHANGED <<history,ever,absent,floor,keys,firstKeys,pending,backupReady,
                              savedRows,savedEver,savedAbsent,savedFloor,staleAccepted,foreignAccepted>>
Prepare(actor,key,body) == /\ pending = None /\ actor \in Sources /\ key \in Keys /\ body \in Bodies
                           /\ pending' = [history |-> history, actor |-> actor, key |-> key, body |-> body]
                           /\ UNCHANGED <<history,rows,ever,absent,floor,keys,firstKeys,backupReady,
                                           savedRows,savedEver,savedAbsent,savedFloor,staleAccepted,foreignAccepted>>
AcceptSettlement == /\ pending # None /\ (pending.actor = Owner \/ Fault = "foreign_owner")
                    /\ (pending.history = history \/ Fault = "old_restore")
                    /\ (keys[pending.key] = None \/ Fault = "rebind_key")
                    /\ pending.body.through >= floor
                    /\ pending.body.missing \subseteq (floor+1)..pending.body.through
                    /\ (pending.body.missing = {s \in (floor+1)..pending.body.through: ever[s] = None}
                        \/ Fault = "bad_absence")
                    /\ floor' = pending.body.through
                    /\ absent' = absent \cup pending.body.missing
                    /\ keys' = [keys EXCEPT ![pending.key] = pending.body]
                    /\ firstKeys' = IF firstKeys[pending.key] = None
                                     THEN [firstKeys EXCEPT ![pending.key] = pending.body] ELSE firstKeys
                    /\ staleAccepted' = (staleAccepted \/ pending.history # history)
                    /\ foreignAccepted' = (foreignAccepted \/ pending.actor # Owner)
                    /\ pending' = None
                    /\ UNCHANGED <<history,rows,ever,backupReady,savedRows,savedEver,savedAbsent,savedFloor>>
Duplicate == /\ pending # None /\ pending.actor = Owner /\ pending.history = history
             /\ keys[pending.key] = pending.body /\ pending' = None
             /\ UNCHANGED <<history,rows,ever,absent,floor,keys,firstKeys,backupReady,
                             savedRows,savedEver,savedAbsent,savedFloor,staleAccepted,foreignAccepted>>
RejectOrLoseRequest == /\ pending # None /\ pending' = None
                       /\ UNCHANGED <<history,rows,ever,absent,floor,keys,firstKeys,backupReady,
                                       savedRows,savedEver,savedAbsent,savedFloor,staleAccepted,foreignAccepted>>
Backup == /\ ~backupReady /\ backupReady' = TRUE
          /\ savedRows' = rows /\ savedEver' = ever /\ savedAbsent' = absent /\ savedFloor' = floor
          /\ UNCHANGED <<history,rows,ever,absent,floor,keys,firstKeys,pending,staleAccepted,foreignAccepted>>
Restore == /\ backupReady /\ history < MaxRestores /\ history' = history + 1
           /\ rows' = savedRows /\ ever' = savedEver /\ absent' = savedAbsent /\ floor' = savedFloor
           /\ keys' = EmptyKeys /\ firstKeys' = EmptyKeys
           /\ UNCHANGED <<pending,backupReady,savedRows,savedEver,savedAbsent,savedFloor,staleAccepted,foreignAccepted>>
Next == (\E s \in Seqs,v \in Values: Submit(s,v)) \/ (\E s \in Seqs: Compact(s))
        \/ (\E a \in Sources,k \in Keys,b \in Bodies: Prepare(a,k,b))
        \/ AcceptSettlement \/ Duplicate \/ RejectOrLoseRequest \/ Backup \/ Restore
ReplaySpec == Init /\ [][Next]_vars
NoSettledHistoryWitness == ~(floor > 0 /\ absent # {})
NoCompactedHistoryWitness == ~(\E s \in Seqs: rows[s] = None /\ ever[s] # None)
NoRestoredPendingWitness == ~(history > 0 /\ pending # None /\ pending.history # history)
=======================================================================
