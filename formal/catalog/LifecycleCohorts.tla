---------------------- MODULE LifecycleCohorts ----------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Records, Members, MaxOwner, MaxHistory, Fault
ASSUME Parameters ==
 /\ IsFiniteSet(Records) /\ Records # {} /\ 0 \notin Records
 /\ Members \subseteq Records /\ Members # {}
 /\ MaxOwner \in Nat /\ MaxOwner > 0 /\ MaxHistory \in Nat /\ MaxHistory > 0
 /\ Fault \in {"none","unconsumed","no_frame","wrong_locator","stale_source",
               "stale_fence","guard","stale_guard","drop_exception","wrong_payload","counts"}

\* One immutable cohort in one producer epoch. Facts are opaque values.
\* Publishing consumes exact standalone facts. Eligible abstracts the current
\* conjunction of retention, consumption, settlement and custody checks.
\* Backend transactions are atomic; hashes and the Go parser are not proved.
\* History change fences work but does not model restoring external objects or
\* composing arbitrary source/control policies across database snapshots.
VARIABLES source, frame, exceptions, retired, proved, current, stored, locator,
 owner, history, prepared, preparedOwner, preparedHistory, preparedFacts,
 preparedEligible, published, ready, protected, receiptRetired, receiptRetained,
 reported, badFence
vars == <<source,frame,exceptions,retired,proved,current,stored,locator,
 owner,history,prepared,preparedOwner,preparedHistory,preparedFacts,
 preparedEligible,published,ready,protected,receiptRetired,receiptRetained,
 reported,badFence>>
Eligible == ready \ protected
Other(r) == IF Records \ {r} = {} THEN r ELSE CHOOSE x \in Records \ {r}: TRUE
Init ==
 /\ source = Records /\ frame = {} /\ exceptions = {} /\ retired = {} /\ proved = {}
 /\ current = [r \in Records |-> 0] /\ stored = current /\ locator = [r \in Records |-> r]
 /\ owner = 1 /\ history = 1 /\ prepared = FALSE /\ preparedOwner = 1 /\ preparedHistory = 1
 /\ preparedFacts = current /\ preparedEligible = {} /\ published = FALSE
 /\ ready = Records /\ protected = {} /\ receiptRetired = {} /\ receiptRetained = {}
 /\ reported = {} /\ badFence = FALSE

Prepare ==
 /\ ~published /\ Members \subseteq source
 /\ prepared' = TRUE /\ preparedOwner' = owner /\ preparedHistory' = history
 /\ preparedFacts' = current /\ preparedEligible' = Eligible
 /\ UNCHANGED <<source,frame,exceptions,retired,proved,current,stored,locator,
                owner,history,published,ready,protected,receiptRetired,receiptRetained,reported,badFence>>

ChangeSource(r) ==
 /\ r \in Members \cap source /\ current[r] = 0
 /\ current' = [current EXCEPT ![r] = 1]
 /\ stored' = [stored EXCEPT ![r] = 1]
 /\ UNCHANGED <<source,frame,exceptions,retired,proved,locator,owner,history,prepared,
                preparedOwner,preparedHistory,preparedFacts,preparedEligible,published,
                ready,protected,receiptRetired,receiptRetained,reported,badFence>>

Publish ==
 /\ prepared /\ ~published /\ Members \subseteq source
 /\ ((preparedOwner = owner /\ preparedHistory = history) \/ Fault = "stale_fence")
 /\ ((\A r \in Members: preparedFacts[r] = current[r]) \/ Fault = "stale_source")
 /\ source' = IF Fault = "unconsumed" THEN source ELSE source \ Members
 /\ frame' = IF Fault = "no_frame" THEN {} ELSE Members
 /\ stored' = [r \in Records |-> IF r \in Members THEN preparedFacts[r] ELSE stored[r]]
 /\ locator' = [r \in Records |-> IF r \in Members /\ Fault = "wrong_locator" THEN Other(r) ELSE locator[r]]
 /\ published' = TRUE
 /\ badFence' = (badFence \/ preparedOwner # owner \/ preparedHistory # history)
 /\ UNCHANGED <<exceptions,retired,proved,current,owner,history,prepared,
                preparedOwner,preparedHistory,preparedFacts,preparedEligible,
                ready,protected,receiptRetired,receiptRetained,reported>>

Chosen == IF Fault = "guard" THEN frame
          ELSE IF Fault = "stale_guard" THEN frame \cap preparedEligible
          ELSE frame \cap Eligible
Retire(a,h) ==
 LET remove == Chosen
     keep == frame \ remove
 IN /\ frame # {} /\ remove # {}
    /\ ((a = owner /\ h = history) \/ Fault = "stale_fence")
    /\ exceptions' = exceptions \cup (IF Fault = "drop_exception" THEN {} ELSE keep)
    /\ retired' = retired \cup remove /\ proved' = proved \cup (remove \cap Eligible)
    /\ stored' = [r \in Records |-> IF r \in keep /\ Fault = "wrong_payload" THEN 1-current[r] ELSE stored[r]]
    /\ locator' = [r \in Records |-> IF r \in remove THEN 0 ELSE locator[r]]
    /\ receiptRetired' = remove /\ receiptRetained' = keep
    /\ reported' = IF Fault = "counts" THEN {} ELSE remove
    /\ frame' = {} /\ badFence' = (badFence \/ a # owner \/ h # history)
    /\ UNCHANGED <<source,current,owner,history,prepared,preparedOwner,preparedHistory,
                   preparedFacts,preparedEligible,published,ready,protected>>

RetireException(r,a,h) ==
 /\ r \in exceptions /\ (r \in Eligible \/ Fault = "guard")
 /\ ((a = owner /\ h = history) \/ Fault = "stale_fence")
 /\ exceptions' = exceptions \ {r} /\ retired' = retired \cup {r}
 /\ proved' = IF r \in Eligible THEN proved \cup {r} ELSE proved
 /\ locator' = [locator EXCEPT ![r] = 0]
 /\ badFence' = (badFence \/ a # owner \/ h # history)
 /\ UNCHANGED <<source,frame,current,stored,owner,history,prepared,preparedOwner,
                preparedHistory,preparedFacts,preparedEligible,published,ready,
                protected,receiptRetired,receiptRetained,reported>>

Protect(r) ==
 /\ r \in Members \ retired /\ r \notin protected /\ protected' = protected \cup {r}
 /\ UNCHANGED <<source,frame,exceptions,retired,proved,current,stored,locator,owner,history,
                prepared,preparedOwner,preparedHistory,preparedFacts,preparedEligible,published,ready,
                receiptRetired,receiptRetained,reported,badFence>>
Release(r) ==
 /\ r \in protected /\ protected' = protected \ {r}
 /\ UNCHANGED <<source,frame,exceptions,retired,proved,current,stored,locator,owner,history,
                prepared,preparedOwner,preparedHistory,preparedFacts,preparedEligible,published,ready,
                receiptRetired,receiptRetained,reported,badFence>>
SetReady(r) ==
 /\ r \in Members /\ ready' = IF r \in ready THEN ready \ {r} ELSE ready \cup {r}
 /\ UNCHANGED <<source,frame,exceptions,retired,proved,current,stored,locator,owner,history,
                prepared,preparedOwner,preparedHistory,preparedFacts,preparedEligible,published,protected,
                receiptRetired,receiptRetained,reported,badFence>>
ChangeOwner ==
 /\ owner < MaxOwner /\ owner' = owner+1
 /\ UNCHANGED <<source,frame,exceptions,retired,proved,current,stored,locator,history,
                prepared,preparedOwner,preparedHistory,preparedFacts,preparedEligible,published,ready,protected,
                receiptRetired,receiptRetained,reported,badFence>>
ChangeHistory ==
 /\ history < MaxHistory /\ history' = history+1
 /\ UNCHANGED <<source,frame,exceptions,retired,proved,current,stored,locator,owner,
                prepared,preparedOwner,preparedHistory,preparedFacts,preparedEligible,published,ready,protected,
                receiptRetired,receiptRetained,reported,badFence>>

Next == Prepare \/ Publish \/ ChangeOwner \/ ChangeHistory
 \/ (\E r \in Members: ChangeSource(r) \/ Protect(r) \/ Release(r) \/ SetReady(r))
 \/ (\E a \in 1..MaxOwner, h \in 1..MaxHistory: Retire(a,h)
       \/ (\E r \in Members: RetireException(r,a,h)))
CohortSpec == Init /\ [][Next]_vars

TypeOK ==
 /\ source \subseteq Records /\ frame \subseteq Members /\ exceptions \subseteq Members
 /\ retired \subseteq Members /\ proved \subseteq Members
 /\ current \in [Records -> {0,1}] /\ stored \in [Records -> {0,1}]
 /\ locator \in [Records -> Records \cup {0}]
 /\ owner \in 1..MaxOwner /\ history \in 1..MaxHistory
 /\ preparedOwner \in 1..MaxOwner /\ preparedHistory \in 1..MaxHistory
 /\ prepared \in BOOLEAN /\ published \in BOOLEAN /\ badFence \in BOOLEAN
 /\ preparedFacts \in [Records -> {0,1}] /\ preparedEligible \subseteq Records
 /\ ready \subseteq Records /\ protected \subseteq Members
 /\ receiptRetired \subseteq Members /\ receiptRetained \subseteq Members
 /\ reported \subseteq Members
Representation ==
 /\ source \cup frame \cup exceptions \cup retired = Records
 /\ source \cap frame = {} /\ source \cap exceptions = {} /\ source \cap retired = {}
 /\ frame \cap exceptions = {} /\ frame \cap retired = {} /\ exceptions \cap retired = {}
 /\ (\A r \in Records \ retired: stored[r] = current[r] /\ locator[r] = r)
 /\ (\A r \in retired: locator[r] = 0)
CohortSafety ==
 /\ ~badFence /\ retired \subseteq proved /\ retired \cap protected = {}
 /\ receiptRetired \cap receiptRetained = {}
 /\ reported = receiptRetired
 /\ receiptRetired \subseteq retired
 /\ (published => source = Records \ Members)
PhaseOK ==
 /\ (~published => source = Records /\ frame = {} /\ exceptions = {} /\ retired = {}
                   /\ receiptRetired = {} /\ receiptRetained = {})
 /\ (frame # {} => frame = Members /\ exceptions = {} /\ retired = {}
                   /\ receiptRetired = {} /\ receiptRetained = {})
 /\ (published /\ frame = {} => receiptRetired \cup receiptRetained = Members /\ receiptRetired # {})
\* Reported exact membership is stronger than an independently stored count.
\* Runtime counts are derived from its validated, duplicate-free sequence lists.
CohortInvariant == TypeOK /\ PhaseOK /\ Representation /\ CohortSafety
NoRetirementWitness == receiptRetired = {}
NoExceptionWitness == exceptions = {}
====================================================================
