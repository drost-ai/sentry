--------------------- MODULE TerminalRetirement ---------------------
EXTENDS Naturals, FiniteSets
CONSTANT Fault
ASSUME Parameters == Fault \in {"none", "protection", "floor", "horizon", "counts"}
Horizons == {"outcome", "receipt", "tombstone"}
VARIABLES rep, floor, protected, horizons, fused
vars == <<rep, floor, protected, horizons, fused>>

\* One fully expired, identified record with exactly its two valid completed
\* intents, no envelope/body/custody, and a current authorized store owner.
\* Those implementation checks are preconditions, not proved here.
Init == /\ rep = [record |-> TRUE, intents |-> TRUE, receipts |-> FALSE, count |-> 0]
        /\ floor = FALSE /\ protected = FALSE /\ horizons = {} /\ fused = FALSE
CompressRep(s) == [s EXCEPT !.intents = FALSE, !.receipts = TRUE, !.count = @ + 2]
DropRep(s) == [s EXCEPT !.record = FALSE]
ExpireRep(s) == [s EXCEPT !.receipts = FALSE]
DirectRep(s) == [s EXCEPT !.record = FALSE, !.intents = FALSE, !.receipts = FALSE, !.count = @ + 2]

Compress == /\ rep.record /\ rep.intents /\ floor /\ ~protected
            /\ "outcome" \in horizons /\ rep' = CompressRep(rep)
            /\ UNCHANGED <<floor, protected, horizons, fused>>
Drop == /\ rep.record /\ ~rep.intents /\ rep.receipts /\ floor /\ ~protected
        /\ "tombstone" \in horizons /\ rep' = DropRep(rep)
        /\ UNCHANGED <<floor, protected, horizons, fused>>
Expire == /\ ~rep.record /\ rep.receipts /\ "receipt" \in horizons
          /\ rep' = ExpireRep(rep)
          /\ UNCHANGED <<floor, protected, horizons, fused>>
Direct == /\ rep.record /\ rep.intents
          /\ (floor \/ Fault = "floor")
          /\ (~protected \/ Fault = "protection")
          /\ (horizons = Horizons \/ Fault = "horizon")
          /\ rep' = IF Fault = "counts" THEN [DirectRep(rep) EXCEPT !.count = rep.count] ELSE DirectRep(rep)
          /\ fused' = TRUE
          /\ UNCHANGED <<floor, protected, horizons>>
Protect == /\ rep.record /\ ~protected /\ protected' = TRUE
           /\ UNCHANGED <<rep, floor, horizons, fused>>
Release == /\ protected /\ protected' = FALSE
           /\ UNCHANGED <<rep, floor, horizons, fused>>
Settle == /\ ~floor /\ floor' = TRUE
          /\ UNCHANGED <<rep, protected, horizons, fused>>
Age(h) == /\ h \in Horizons \ horizons /\ horizons' = horizons \cup {h}
          /\ UNCHANGED <<rep, floor, protected, fused>>
Next == Compress \/ Drop \/ Expire \/ Direct \/ Protect \/ Release \/ Settle
        \/ (\E h \in Horizons: Age(h))
TerminalSpec == Init /\ [][Next]_vars

TypeOK == /\ rep \in [record: BOOLEAN, intents: BOOLEAN, receipts: BOOLEAN, count: {0,2}]
          /\ floor \in BOOLEAN /\ protected \in BOOLEAN /\ fused \in BOOLEAN
          /\ horizons \subseteq Horizons
RepresentationOK == /\ (rep.intents => rep.record /\ ~rep.receipts)
                    /\ (rep.count = IF rep.intents THEN 0 ELSE 2)
                    /\ (rep.receipts => "outcome" \in horizons)
                    /\ (~rep.record => ~rep.intents)
TerminalSafety == /\ (~rep.record => floor /\ ~protected /\ {"outcome","tombstone"} \subseteq horizons)
                  /\ (fused => ~rep.record /\ ~rep.receipts /\ horizons = Horizons)
                  /\ (rep.count = IF rep.intents THEN 0 ELSE 2)
TerminalInvariant == TypeOK /\ RepresentationOK /\ TerminalSafety
NoDirectWitness == ~fused
=====================================================================
