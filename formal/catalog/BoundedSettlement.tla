----------------------- MODULE BoundedSettlement -----------------------
EXTENDS Naturals, FiniteSets
CONSTANTS MaxSeq, MaxRestores, Fingerprints, Sources, Owner, NoFingerprint, Fault
ASSUME Parameters == /\ MaxSeq \in Nat \ {0}
                     /\ MaxRestores \in Nat
                     /\ Fingerprints # {} /\ NoFingerprint \notin Fingerprints
                     /\ Owner \in Sources
                     /\ Fault \in {"none","unbound_key","allow_closed_prefix","stale_history","foreign_source"}
Histories == 0..MaxRestores
Numbers == 1..MaxSeq
Bindings == [history: Histories, key: Numbers, fingerprint: Fingerprints]
VARIABLES floor, history, snapshot, lastKind, lastKey, lastFingerprint,
          accepted, foreignAccepted, result, reply
vars == <<floor,history,snapshot,lastKind,lastKey,lastFingerprint,
          accepted,foreignAccepted,result,reply>>
NoReply == [history |-> 0, key |-> 0, fingerprint |-> NoFingerprint]
Init == /\ floor = 0 /\ history = 0 /\ snapshot = 0
        /\ lastKind = "none" /\ lastKey = 0 /\ lastFingerprint = NoFingerprint
        /\ accepted = {} /\ foreignAccepted = FALSE
        /\ result = "none" /\ reply = NoReply

\* The model assumes an advancing settlement has passed the existing exact
\* committed/declared-absent verifier. It checks bounded receipt history only.
\* A key is canonical for its requested prefix, and unknown closed prefixes
\* cannot be accepted again. Legacy progress may retire the latest v2 receipt.
Submit(source,rh,key,n,fp) ==
 /\ source \in Sources /\ rh \in Histories /\ key \in Numbers
 /\ n \in Numbers /\ fp \in Fingerprints
 /\ IF ~(source = Owner \/ Fault = "foreign_source")
        \/ ~(rh = history \/ Fault = "stale_history")
        \/ ~(key = n \/ Fault = "unbound_key")
    THEN /\ result' = "refused" /\ reply' = NoReply
         /\ UNCHANGED <<floor,history,snapshot,lastKind,lastKey,lastFingerprint,accepted,foreignAccepted>>
    ELSE IF lastKind = "bounded" /\ lastKey = key
         THEN /\ result' = IF fp = lastFingerprint THEN "duplicate" ELSE "conflict"
              /\ reply' = IF fp = lastFingerprint
                          THEN [history |-> history,key |-> key,fingerprint |-> fp] ELSE NoReply
              /\ UNCHANGED <<floor,history,snapshot,lastKind,lastKey,lastFingerprint,accepted,foreignAccepted>>
         ELSE IF n <= floor /\ Fault # "allow_closed_prefix"
              THEN /\ result' = "history_unavailable" /\ reply' = NoReply
                   /\ UNCHANGED <<floor,history,snapshot,lastKind,lastKey,lastFingerprint,accepted,foreignAccepted>>
              ELSE /\ floor' = n /\ lastKind' = "bounded"
                   /\ lastKey' = key /\ lastFingerprint' = fp
                   /\ accepted' = accepted \cup {[history |-> rh,key |-> key,fingerprint |-> fp]}
                   /\ foreignAccepted' = (foreignAccepted \/ source # Owner)
                   /\ result' = "accepted"
                   /\ reply' = [history |-> rh,key |-> key,fingerprint |-> fp]
                   /\ UNCHANGED <<history,snapshot>>

LegacyAdvance(n) == /\ n \in Numbers /\ n > floor
                    /\ floor' = n /\ lastKind' = "legacy" /\ lastKey' = 0
                    /\ lastFingerprint' = NoFingerprint
                    /\ result' = "legacy" /\ reply' = NoReply
                    /\ UNCHANGED <<history,snapshot,accepted,foreignAccepted>>
Snapshot == /\ snapshot' = floor /\ result' = "snapshot" /\ reply' = NoReply
            /\ UNCHANGED <<floor,history,lastKind,lastKey,lastFingerprint,accepted,foreignAccepted>>
Restore == /\ history < MaxRestores /\ history' = history + 1
           /\ floor' = snapshot /\ lastKind' = "none" /\ lastKey' = 0
           /\ lastFingerprint' = NoFingerprint /\ result' = "restored" /\ reply' = NoReply
           /\ UNCHANGED <<snapshot,accepted,foreignAccepted>>
Next == (\E source \in Sources,rh \in Histories,key \in Numbers,n \in Numbers,fp \in Fingerprints: Submit(source,rh,key,n,fp))
        \/ (\E n \in Numbers: LegacyAdvance(n)) \/ Snapshot \/ Restore
BoundedSpec == Init /\ [][Next]_vars

TypeOK == /\ floor \in 0..MaxSeq /\ history \in Histories /\ snapshot \in 0..MaxSeq
          /\ lastKind \in {"none","bounded","legacy"} /\ lastKey \in 0..MaxSeq
          /\ lastFingerprint \in Fingerprints \cup {NoFingerprint}
          /\ accepted \subseteq Bindings /\ foreignAccepted \in BOOLEAN
          /\ result \in {"none","refused","duplicate","conflict","history_unavailable","accepted","legacy","snapshot","restored"}
          /\ reply \in Bindings \cup {NoReply}
NoRebinding == \A a,b \in accepted: (a.history = b.history /\ a.key = b.key) => a.fingerprint = b.fingerprint
ClosedHistory == \A a \in accepted: /\ a.history <= history
                                     /\ (a.history = history => a.key <= floor)
LastSound == lastKind = "bounded" =>
             /\ lastKey \in Numbers /\ lastKey <= floor /\ lastFingerprint \in Fingerprints
             /\ [history |-> history,key |-> lastKey,fingerprint |-> lastFingerprint] \in accepted
ReplySound == result \in {"accepted","duplicate"} => reply \in accepted
BoundedSafety == NoRebinding /\ ~foreignAccepted /\ ReplySound
BoundedInvariant == TypeOK /\ ClosedHistory /\ LastSound /\ BoundedSafety
NoRetiredReceiptWitness == result # "history_unavailable"
NoRestoreWitness == ~(history > 0 /\ result = "accepted")
========================================================================
