------------------------ MODULE CohortPhases ------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Records, Fault
ASSUME Parameters == /\ Records # {} /\ IsFiniteSet(Records)
 /\ Fault \in {"none","no_receipt","extra_phase","protected","unsettled",
               "early","resurrect","wrong_refs","drop_with_parts","expire_pinned"}
Phases == {"raw","derived"}
Keys == Records \X Phases
Parts(r) == {<<r,p>>: p \in Phases}
VARIABLES present, detail, refs, proofs, ever, floor, protected,
          outcomeAge, recordAge, receiptAge, removed, badDecision
vars == <<present,detail,refs,proofs,ever,floor,protected,outcomeAge,recordAge,receiptAge,removed,badDecision>>
\* One source's completed terminal facts. Repacking changes immutable frame IDs
\* and slots, represented by exact current part references. Hash/key validation,
\* current owner/authority and actual codec behavior are implementation premises.
Init == /\ present = Records /\ detail = Keys /\ refs = Keys /\ proofs = {}
        /\ ever = {} /\ floor = {} /\ protected = {} /\ outcomeAge = {}
        /\ recordAge = {} /\ receiptAge = {} /\ removed = {} /\ badDecision = FALSE
Compact(k) ==
 /\ k \in detail /\ k[1] \in present
 /\ (k[1] \in floor \/ Fault = "unsettled")
 /\ (k[1] \notin protected \/ Fault = "protected")
 /\ (k[1] \in outcomeAge \/ Fault = "early")
 /\ detail' = detail \ (IF Fault = "extra_phase" THEN Parts(k[1]) ELSE {k})
 /\ refs' = IF Fault = "wrong_refs" THEN refs ELSE
             refs \ (IF Fault = "extra_phase" THEN Parts(k[1]) ELSE {k})
 /\ proofs' = IF Fault = "no_receipt" THEN proofs ELSE proofs \cup {k}
 /\ ever' = IF Fault = "no_receipt" THEN ever ELSE ever \cup {k}
 /\ removed' = removed \cup {k}
 /\ badDecision' = (badDecision \/ k[1] \notin floor \/ k[1] \in protected \/ k[1] \notin outcomeAge)
 /\ UNCHANGED <<present,floor,protected,outcomeAge,recordAge,receiptAge>>
Drop(r) ==
 /\ r \in present /\ r \in floor /\ r \notin protected /\ r \in recordAge
 /\ (Parts(r) \cap detail = {} \/ Fault = "drop_with_parts")
 /\ (Parts(r) \subseteq proofs \/ Fault = "drop_with_parts")
 /\ present' = present \ {r}
 /\ detail' = detail \ Parts(r) /\ refs' = refs \ Parts(r)
 /\ UNCHANGED <<proofs,ever,floor,protected,outcomeAge,recordAge,receiptAge,removed,badDecision>>
Expire(k) ==
 /\ k \in proofs /\ k \in receiptAge
 /\ (k[1] \notin present \/ Fault = "expire_pinned")
 /\ proofs' = proofs \ {k}
 /\ UNCHANGED <<present,detail,refs,ever,floor,protected,outcomeAge,recordAge,receiptAge,removed,badDecision>>
\* Configured horizons may be extended or shortened for pending work. Previously
\* removed detail never returns just because a new horizon would retain it.
SetOutcomeAge(r) ==
 /\ r \in Records
 /\ outcomeAge' = (IF r \in outcomeAge THEN outcomeAge \ {r} ELSE outcomeAge \cup {r})
 /\ detail' = (IF Fault = "resurrect" /\ r \in present /\ r \in outcomeAge
              THEN detail \cup (Parts(r) \cap removed) ELSE detail)
 /\ refs' = (IF Fault = "resurrect" /\ r \in present /\ r \in outcomeAge
              THEN refs \cup (Parts(r) \cap removed) ELSE refs)
 /\ UNCHANGED <<present,proofs,ever,floor,protected,recordAge,receiptAge,removed,badDecision>>
SetRecordAge(r) == /\ r \in Records
 /\ recordAge' = (IF r \in recordAge THEN recordAge \ {r} ELSE recordAge \cup {r})
 /\ UNCHANGED <<present,detail,refs,proofs,ever,floor,protected,outcomeAge,receiptAge,removed,badDecision>>
SetReceiptAge(k) == /\ k \in Keys
 /\ receiptAge' = (IF k \in receiptAge THEN receiptAge \ {k} ELSE receiptAge \cup {k})
 /\ UNCHANGED <<present,detail,refs,proofs,ever,floor,protected,outcomeAge,recordAge,removed,badDecision>>
Protect(r) == /\ r \in present /\ r \notin protected /\ protected' = protected \cup {r}
 /\ UNCHANGED <<present,detail,refs,proofs,ever,floor,outcomeAge,recordAge,receiptAge,removed,badDecision>>
Release(r) == /\ r \in protected /\ protected' = protected \ {r}
 /\ UNCHANGED <<present,detail,refs,proofs,ever,floor,outcomeAge,recordAge,receiptAge,removed,badDecision>>
Settle(r) == /\ r \in Records \ floor /\ floor' = floor \cup {r}
 /\ UNCHANGED <<present,detail,refs,proofs,ever,protected,outcomeAge,recordAge,receiptAge,removed,badDecision>>
Next == (\E k \in Keys: Compact(k) \/ Expire(k) \/ SetReceiptAge(k))
 \/ (\E r \in Records: Drop(r) \/ SetOutcomeAge(r) \/ SetRecordAge(r) \/ Protect(r) \/ Release(r) \/ Settle(r))
PhaseSpec == Init /\ [][Next]_vars
TypeOK == /\ present \subseteq Records /\ detail \subseteq Keys /\ refs \subseteq Keys
 /\ proofs \subseteq Keys /\ ever \subseteq Keys /\ floor \subseteq Records
 /\ protected \subseteq present /\ outcomeAge \subseteq Records /\ recordAge \subseteq Records
 /\ receiptAge \subseteq Keys /\ removed \subseteq Keys /\ badDecision \in BOOLEAN
PhaseSafety ==
 /\ ~badDecision
 /\ refs = detail /\ detail \subseteq present \X Phases
 /\ detail \cap removed = {} /\ removed = ever
 /\ (\A r \in present: Parts(r) \ detail \subseteq proofs)
 /\ proofs \subseteq ever
 /\ (\A r \in Records \ present: r \in floor /\ r \notin protected /\ Parts(r) \subseteq ever)
PhaseInvariant == TypeOK /\ PhaseSafety
NoPartialWitness == \A r \in present: Parts(r) \cap detail \in {{},Parts(r)}
NoRetirementWitness == present = Records
====================================================================
