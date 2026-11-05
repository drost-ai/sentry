--------------------- MODULE CatalogPairPacking ---------------------
EXTENDS Integers, Sequences
CONSTANTS Target, Subject, Policy, RawID, DerivedID,
          RawCreated, DerivedCreated, RawUpdated, DerivedUpdated

\* Pure representation laws, not a state-machine or Go refinement proof.
\* Eligibility (two successful catalog-only outcomes, same scope and policy,
\* valid IDs/times, zero attempts/reason/blobs) is checked by the caller.
None == [present |-> FALSE, value |-> "absent"]
Some(o) == [present |-> TRUE, value |-> o]
Outcome(id, created, updated) ==
 [id |-> id, created |-> created, updated |-> updated]
Intent(kind, id, created, updated) ==
 [id |-> id, kind |-> kind, target |-> Target, subject |-> Subject,
  state |-> "done", reason |-> "", policy |-> Policy,
  created |-> created, updated |-> updated, attempts |-> 0,
  blobs |-> <<>>, catalogOnly |-> TRUE]
Packed == [target |-> Target, subject |-> Subject, policy |-> Policy,
           raw |-> Some(Outcome(RawID, RawCreated, RawUpdated)),
           derived |-> Some(Outcome(DerivedID, DerivedCreated, DerivedUpdated))]
Decode(p, kind) ==
 LET optional == IF kind = "raw" THEN p.raw ELSE p.derived
     o == optional.value
 IN IF ~optional.present THEN None
    ELSE [id |-> o.id, kind |-> kind, target |-> p.target,
          subject |-> p.subject, state |-> "done", reason |-> "",
          policy |-> p.policy, created |-> o.created, updated |-> o.updated,
          attempts |-> 0, blobs |-> <<>>, catalogOnly |-> TRUE]
RemoveRaw(p) == [p EXCEPT !.raw = None]
RemoveDerived(p) == [p EXCEPT !.derived = None]
=====================================================================
