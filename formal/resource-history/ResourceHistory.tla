---------------------------- MODULE ResourceHistory ----------------------------
EXTENDS Naturals, FiniteSets, TLC
CONSTANTS Members, OldLegacy, NativeMembers,
          IgnoreBackfill, IgnoreLegacy, IgnoreNative, IgnoreWork, IgnoreHorizon
VARIABLES legacy, counted, refs, native, indexed, work, deleted,
          header, scratch, clock, horizon, authorized
vars == <<legacy,counted,refs,native,indexed,work,deleted,header,scratch,
          clock,horizon,authorized>>
Init == /\ legacy = OldLegacy /\ counted = {} /\ refs = 0
        /\ native = NativeMembers /\ indexed = FALSE /\ work = FALSE
        /\ deleted = FALSE /\ header = TRUE /\ scratch = TRUE
        /\ clock = 0 /\ horizon = 1 /\ authorized = TRUE
Backfill(m) == /\ ~indexed /\ m \in legacy \ counted
               /\ counted' = counted \cup {m} /\ refs' = refs + 1
               /\ UNCHANGED <<legacy,native,indexed,work,deleted,header,scratch,
                              clock,horizon,authorized>>
FinishIndex == /\ legacy \subseteq counted /\ ~indexed /\ indexed' = TRUE
               /\ UNCHANGED <<legacy,counted,refs,native,work,deleted,header,
                              scratch,clock,horizon,authorized>>
Extract(m) == /\ header /\ m \in native \ legacy
              /\ legacy' = legacy \cup {m} /\ counted' = counted \cup {m}
              /\ refs' = refs + 1
              /\ UNCHANGED <<native,indexed,work,deleted,header,scratch,
                             clock,horizon,authorized>>
Release(m) == /\ m \in legacy /\ legacy' = legacy \ {m}
              /\ counted' = counted \ {m}
              /\ refs' = IF m \in counted THEN refs - 1 ELSE refs
              /\ UNCHANGED <<native,indexed,work,deleted,header,scratch,
                             clock,horizon,authorized>>
RetireNative == /\ native # {} /\ native' = {}
                /\ UNCHANGED <<legacy,counted,refs,indexed,work,deleted,header,
                               scratch,clock,horizon,authorized>>
StartWork == /\ header /\ ~work /\ work' = TRUE
             /\ UNCHANGED <<legacy,counted,refs,native,indexed,deleted,header,
                            scratch,clock,horizon,authorized>>
FinishWork == /\ work /\ work' = FALSE
              /\ UNCHANGED <<legacy,counted,refs,native,indexed,deleted,header,
                             scratch,clock,horizon,authorized>>
DeleteVersions == /\ ~deleted /\ ~work /\ deleted' = TRUE
                  /\ UNCHANGED <<legacy,counted,refs,native,indexed,work,header,
                                 scratch,clock,horizon,authorized>>
Tick == /\ clock < 3 /\ clock' = clock + 1
        /\ UNCHANGED <<legacy,counted,refs,native,indexed,work,deleted,header,
                       scratch,horizon,authorized>>
Extend == /\ header /\ horizon < 3 /\ horizon' = horizon + 1
          /\ UNCHANGED <<legacy,counted,refs,native,indexed,work,deleted,header,
                         scratch,clock,authorized>>
Compact == /\ deleted /\ header /\ scratch /\ ~work /\ clock >= horizon
           /\ scratch' = FALSE
           /\ UNCHANGED <<legacy,counted,refs,native,indexed,work,deleted,header,
                          clock,horizon,authorized>>
Retire == /\ header /\ deleted
          /\ (indexed \/ IgnoreBackfill)
          /\ (refs = 0 \/ IgnoreLegacy)
          /\ (native = {} \/ IgnoreNative)
          /\ (~work \/ IgnoreWork)
          /\ (clock >= horizon \/ IgnoreHorizon)
          /\ header' = FALSE /\ scratch' = FALSE
          /\ authorized' = (indexed /\ refs = 0 /\ native = {}
                            /\ ~work /\ clock >= horizon)
          /\ UNCHANGED <<legacy,counted,refs,native,indexed,work,deleted,clock,horizon>>
Next == (\E m \in Members: Backfill(m) \/ Extract(m) \/ Release(m))
        \/ FinishIndex \/ RetireNative \/ StartWork \/ FinishWork
        \/ DeleteVersions \/ Tick \/ Extend \/ Compact \/ Retire
        \/ (~header /\ UNCHANGED vars)
TypeOK == /\ legacy \subseteq Members /\ counted \subseteq legacy
          /\ native \subseteq NativeMembers /\ refs \in 0..Cardinality(Members)
          /\ indexed \in BOOLEAN /\ work \in BOOLEAN /\ deleted \in BOOLEAN
          /\ header \in BOOLEAN /\ scratch \in BOOLEAN
          /\ clock \in 0..3 /\ horizon \in 1..3 /\ authorized \in BOOLEAN
Invariant == /\ TypeOK /\ refs = Cardinality(counted)
             /\ (indexed => counted = legacy)
             /\ ((legacy # {} \/ native # {} \/ work) => header)
             /\ authorized
Spec == Init /\ [][Next]_vars
=============================================================================
