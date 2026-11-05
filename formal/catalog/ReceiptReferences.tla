--------------------- MODULE ReceiptReferences ---------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Records, Fault
ASSUME Parameters == /\ Records # {} /\ IsFiniteSet(Records)
 /\ Fault \in {"none", "missing_proof", "wrong_member", "keep_alias", "expire_live", "drop_unproved"}
Phases == {"raw", "derived"}
Keys == Records \X Phases
ForRecord(r) == {<<r,p>>: p \in Phases}
VARIABLES present, individual, proofs, aliases, ever, floor, protected,
          outcomeAge, recordAge, receiptAge
vars == <<present,individual,proofs,aliases,ever,floor,protected,outcomeAge,recordAge,receiptAge>>

\* One catalogue's already-expired record metadata. Receipt entries symbolize
\* validated digest, source/phase and exact indexed membership. The Go/SQL
\* validators and current owner/authority are implementation preconditions.
\* This models receipt-mediated retirement. Direct retirement before receipt
\* creation is covered separately by TerminalRetirement.
Init == /\ present = Records /\ individual = Keys
 /\ proofs = {} /\ aliases = {} /\ ever = {}
 /\ floor = {} /\ protected = {} /\ outcomeAge = {} /\ recordAge = {} /\ receiptAge = {}
AliasKey(r,p) == IF Fault = "wrong_member" /\ Records \ {r} # {}
 THEN <<CHOOSE other \in Records \ {r}: TRUE,p>> ELSE <<r,p>>
Compact(r,p,legacy) ==
 /\ r \in present /\ <<r,p>> \in individual /\ r \in floor /\ r \notin protected /\ r \in outcomeAge
 /\ individual' = individual \ {<<r,p>>}
 /\ proofs' = IF Fault = "missing_proof" THEN proofs ELSE proofs \cup {<<r,p>>}
 /\ ever' = IF Fault = "missing_proof" THEN ever ELSE ever \cup {<<r,p>>}
 /\ aliases' = IF legacy THEN aliases ELSE aliases \cup {AliasKey(r,p)}
 /\ UNCHANGED <<present,floor,protected,outcomeAge,recordAge,receiptAge>>
Drop(r) ==
 /\ r \in present /\ r \in floor /\ r \notin protected /\ r \in recordAge
 /\ (ForRecord(r) \subseteq proofs \/ Fault = "drop_unproved")
 /\ (ForRecord(r) \cap individual = {} \/ Fault = "drop_unproved")
 /\ present' = present \ {r}
 /\ individual' = individual \ ForRecord(r)
 /\ aliases' = IF Fault = "keep_alias" THEN aliases ELSE aliases \ ForRecord(r)
 /\ UNCHANGED <<proofs,ever,floor,protected,outcomeAge,recordAge,receiptAge>>
Expire(k) ==
 /\ k \in proofs /\ k \in receiptAge
 /\ (k[1] \notin present \/ Fault = "expire_live")
 /\ proofs' = proofs \ {k}
 /\ UNCHANGED <<present,individual,aliases,ever,floor,protected,outcomeAge,recordAge,receiptAge>>
Protect(r) == /\ r \in present /\ r \notin protected /\ protected' = protected \cup {r}
 /\ UNCHANGED <<present,individual,proofs,aliases,ever,floor,outcomeAge,recordAge,receiptAge>>
Release(r) == /\ r \in protected /\ protected' = protected \ {r}
 /\ UNCHANGED <<present,individual,proofs,aliases,ever,floor,outcomeAge,recordAge,receiptAge>>
Settle(r) == /\ r \notin floor /\ floor' = floor \cup {r}
 /\ UNCHANGED <<present,individual,proofs,aliases,ever,protected,outcomeAge,recordAge,receiptAge>>
AgeOutcome(r) == /\ r \notin outcomeAge /\ outcomeAge' = outcomeAge \cup {r}
 /\ UNCHANGED <<present,individual,proofs,aliases,ever,floor,protected,recordAge,receiptAge>>
AgeRecord(r) == /\ r \notin recordAge /\ recordAge' = recordAge \cup {r}
 /\ UNCHANGED <<present,individual,proofs,aliases,ever,floor,protected,outcomeAge,receiptAge>>
AgeReceipt(k) == /\ k \notin receiptAge /\ receiptAge' = receiptAge \cup {k}
 /\ UNCHANGED <<present,individual,proofs,aliases,ever,floor,protected,outcomeAge,recordAge>>
Next == (\E r \in Records, p \in Phases, legacy \in BOOLEAN: Compact(r,p,legacy))
 \/ (\E r \in Records: Drop(r) \/ Protect(r) \/ Release(r) \/ Settle(r) \/ AgeOutcome(r) \/ AgeRecord(r))
 \/ (\E k \in Keys: Expire(k) \/ AgeReceipt(k))
ReferenceSpec == Init /\ [][Next]_vars
TypeOK == /\ present \subseteq Records /\ individual \subseteq Keys /\ proofs \subseteq Keys
 /\ aliases \subseteq Keys /\ ever \subseteq Keys /\ floor \subseteq Records
 /\ protected \subseteq Records /\ outcomeAge \subseteq Records /\ recordAge \subseteq Records /\ receiptAge \subseteq Keys
ReferenceSafety == /\ aliases \subseteq proofs /\ aliases \subseteq present \X Phases
 /\ (\A r \in Records \ present: /\ r \in floor /\ r \notin protected /\ r \in recordAge /\ ForRecord(r) \subseteq ever)
Representation == /\ individual \subseteq present \X Phases
 /\ individual \cap ever = {} /\ proofs \subseteq ever
 /\ (\A k \in ever: k[1] \in present => k \in proofs)
 /\ protected \subseteq present
 /\ (\A k \in ever: k[1] \in outcomeAge)
ReferenceInvariant == TypeOK /\ ReferenceSafety /\ Representation
NoRetirementWitness == present = Records
=====================================================================
