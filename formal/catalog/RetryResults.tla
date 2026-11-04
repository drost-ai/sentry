------------------------- MODULE RetryResults -------------------------
EXTENDS Naturals
CONSTANTS MaxAttempts, Fault
ASSUME Parameters == /\ MaxAttempts \in Nat \ {0}
                     /\ Fault \in {"none", "stale_error", "duplicate_results"}
Decisions == {"allow", "deny"}
VARIABLES phase, attempts, candidate, candidateCount, stored, storedCount,
          localError, localCount, reply, replyCount
vars == <<phase, attempts, candidate, candidateCount, stored, storedCount,
          localError, localCount, reply, replyCount>>
Init == /\ phase = "ready" /\ attempts = 0 /\ candidate = "none"
        /\ candidateCount = 0 /\ stored = "none" /\ storedCount = 0
        /\ localError = "none" /\ localCount = 0 /\ reply = "none" /\ replyCount = 0
TypeOK == /\ phase \in {"ready", "prepared", "committed", "replied", "failed"}
          /\ attempts \in 0..MaxAttempts
          /\ candidate \in Decisions \cup {"none"}
          /\ candidateCount \in 0..1 /\ stored \in Decisions \cup {"none"}
          /\ storedCount \in 0..1 /\ localError \in {"none", "deny"}
          /\ localCount \in 0..attempts
          /\ reply \in Decisions \cup {"none", "unavailable"}
          /\ replyCount \in 0..MaxAttempts

\* The next attempt may observe different authoritative state. A new
\* callback computes its own decision/effects and must replace old outputs.
Prepare(decision,count) == /\ phase = "ready" /\ attempts < MaxAttempts
                           /\ decision \in Decisions /\ count \in 0..1
                           /\ (decision = "deny" => count = 0)
                           /\ phase' = "prepared" /\ attempts' = attempts + 1
                           /\ candidate' = decision /\ candidateCount' = count
                           /\ localError' = IF decision = "deny" THEN "deny"
                                            ELSE IF Fault = "stale_error" THEN localError ELSE "none"
                           /\ localCount' = IF decision = "deny" THEN 0
                                            ELSE IF Fault = "duplicate_results" THEN localCount + count ELSE count
                           /\ UNCHANGED <<stored, storedCount, reply, replyCount>>
Commit == /\ phase = "prepared" /\ phase' = "committed"
          /\ stored' = candidate /\ storedCount' = candidateCount
          /\ UNCHANGED <<attempts, candidate, candidateCount, localError, localCount, reply, replyCount>>
Abort == /\ phase = "prepared" /\ phase' = "ready"
         /\ UNCHANGED <<attempts, candidate, candidateCount, stored, storedCount, localError, localCount, reply, replyCount>>
CrashBeforeCommit == /\ phase = "prepared" /\ phase' = "ready"
                     /\ localError' = "none" /\ localCount' = 0
                     /\ UNCHANGED <<attempts, candidate, candidateCount, stored, storedCount, reply, replyCount>>
Reply == /\ phase = "committed" /\ phase' = "replied"
         /\ reply' = IF localError = "deny" THEN "deny" ELSE "allow"
         /\ replyCount' = localCount
         /\ UNCHANGED <<attempts, candidate, candidateCount, stored, storedCount, localError, localCount>>
Exhaust == /\ phase = "ready" /\ attempts = MaxAttempts /\ phase' = "failed"
           /\ reply' = "unavailable" /\ replyCount' = 0
           /\ UNCHANGED <<attempts, candidate, candidateCount, stored, storedCount, localError, localCount>>
Next == (\E d \in Decisions, n \in 0..1: Prepare(d,n))
        \/ Commit \/ Abort \/ CrashBeforeCommit \/ Reply \/ Exhaust
RetrySpec == Init /\ [][Next]_vars

AttemptValues == phase \in {"prepared","committed","replied"} =>
                 /\ candidate \in Decisions
                 /\ localError = (IF candidate = "deny" THEN "deny" ELSE "none")
                 /\ localCount = candidateCount
OutcomeValues == /\ (phase \in {"ready","prepared","failed"} => stored = "none" /\ storedCount = 0)
                 /\ (phase \in {"committed","replied"} => stored = candidate /\ storedCount = candidateCount)
ResponseMatchesCommit == /\ (phase = "replied" => reply = stored /\ replyCount = storedCount /\ stored \in Decisions)
                         /\ (phase = "failed" => reply = "unavailable" /\ stored = "none")
RetryInvariant == TypeOK /\ AttemptValues /\ OutcomeValues /\ ResponseMatchesCommit
NoRetrySuccessWitness == ~(phase = "replied" /\ attempts > 1 /\ stored = "allow")
=======================================================================
