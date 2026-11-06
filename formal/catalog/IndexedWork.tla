---------------------- MODULE IndexedWork ----------------------
EXTENDS Naturals, FiniteSets
CONSTANTS N, PageSize, Fault
ASSUME Parameters == /\ N \in Nat \ {0} /\ PageSize \in Nat \ {0}
 /\ Fault \in {"none","owner","rewind","defer","early_drop","disable",
                "timer_loss","retry_age","cross_scope","split_cursor","retired","defer_advances"}
Records == 1..N
Roles == {"bulk","control"}
Birth(r) == r \div 2
Scope(r) == r % 2
BatchAge == 1
OverdueAge == 3
MaxTime == 6
Min(S) == IF S = {} THEN 0 ELSE CHOOSE r \in S: \A s \in S: r <= s
Max(S) == IF S = {} THEN 0 ELSE CHOOSE r \in S: \A s \in S: r >= s
Before(r) == Max({s \in Records: Birth(s) < Birth(r)})

\* Routing entries, not bytes. Atomic catalog publication, valid current
\* custody/record identities and authorized retention are preconditions.
\* Existing raw IO, preservation, replay and publication proofs are separate.
VARIABLES produced, retired, cleaned, assigned, committed, mode, jobs, index,
          after, deferred, feature, marker, admission, now, owner, handle,
          due, born, overdue, segments, retried, drained, rewound, scan,
          badOwner, badRetire, badLoss, badRetry
vars == <<produced,retired,cleaned,assigned,committed,mode,jobs,index,
        after,deferred,feature,marker,admission,now,owner,handle,due,born,overdue,
        segments,retried,drained,rewound,scan,badOwner,badRetire,badLoss,badRetry>>
Init == /\ produced = {} /\ retired = {} /\ cleaned = {} /\ assigned = {}
 /\ committed = {} /\ mode = [r \in Records |-> "legacy"] /\ jobs = {} /\ index = {}
 /\ after = 0 /\ deferred = 0 /\ feature = TRUE /\ marker = TRUE
 /\ admission = TRUE /\ now = 0 /\ owner = [role \in Roles |-> 0]
 /\ handle = owner /\ due = [r \in Records |-> 0] /\ born = due
 /\ overdue = {} /\ segments = {} /\ retried = {} /\ drained = FALSE /\ rewound = FALSE
 /\ scan = [active |-> FALSE, rows |-> {}, a |-> 0, d |-> 0] /\ badOwner = FALSE /\ badRetire = FALSE /\ badLoss = FALSE /\ badRetry = FALSE
CanWork(role) == handle[role] = owner[role] \/ Fault = "owner"
Live == produced \ (retired \cup cleaned \cup committed)
IndexedPending == {r \in Live \ assigned: mode[r] = "indexed"}
Page(a) == {r \in index: r > a /\ Cardinality({s \in index: a < s /\ s < r}) < PageSize}
Start == IF deferred # 0 /\ (deferred \notin IndexedPending \/ now >= Birth(deferred)+BatchAge)
 THEN (IF Fault="defer_advances" THEN Before(deferred) ELSE Min({after,Before(deferred)})) ELSE after
KeepDeferred == IF deferred # 0 /\ (deferred \notin IndexedPending \/ now >= Birth(deferred)+BatchAge) THEN 0 ELSE deferred
Eligible(S) == {r \in S: r \in produced \ (cleaned \cup committed \cup assigned)
 /\ mode[r] = "indexed" /\ (r \notin retired \/ Fault = "retired")
 /\ (now >= Birth(r)+BatchAge \/ Cardinality({s \in S \cap IndexedPending: Scope(s)=Scope(r)}) >= 2)}

Admit(r) ==
 /\ r \notin produced /\ produced' = produced \cup {r} /\ index' = index \cup {r}
 /\ mode' = [mode EXCEPT ![r] = IF admission THEN "indexed" ELSE "legacy"]
 /\ jobs' = (IF admission THEN jobs ELSE jobs \cup {r})
 /\ after' = (IF admission /\ r <= after /\ Fault # "rewind" THEN 0
    ELSE IF admission /\ deferred # 0 THEN Min({after,Before(deferred)}) ELSE after)
 /\ rewound' = (rewound \/ (admission /\ r <= after))
 /\ due' = [due EXCEPT ![r] = Birth(r)] /\ born' = [born EXCEPT ![r] = Birth(r)]
 /\ now' = Birth(r)
 /\ UNCHANGED <<retired,cleaned,assigned,committed,deferred,feature,marker,
        admission,owner,handle,overdue,segments,retried,drained,scan,badOwner,badRetire,badLoss,badRetry>>

Young(S) == (S \cap IndexedPending) \ Eligible(S)
DeferredSet(S,d) == Young(S) \cup (IF d=0 THEN {} ELSE {d})
Groups(S) == IF Fault="cross_scope" THEN (IF Eligible(S)={} THEN {} ELSE {Eligible(S)})
 ELSE {{r \in Eligible(S): Scope(r)=scope}: scope \in {0,1}} \ {{}}
PublishPage(S,a,d) ==
 /\ assigned' = assigned \cup Eligible(S)
 /\ segments' = segments \cup Groups(S)
 /\ after' = (IF S={} THEN a ELSE Max(S))
 /\ deferred' = (IF Fault="defer" THEN 0 ELSE Min(DeferredSet(S,d)))
 /\ index' = (IF Fault="early_drop" THEN index \ Eligible(S) ELSE index)
 /\ badOwner' = (badOwner \/ (handle["bulk"] # owner["bulk"]))
 /\ badRetire' = (badRetire \/ (Eligible(S) \cap retired # {}))
 /\ scan' = [active |-> FALSE, rows |-> {}, a |-> 0, d |-> 0]
 /\ UNCHANGED <<produced,retired,cleaned,committed,mode,jobs,feature,marker,
        admission,now,owner,handle,due,born,overdue,retried,drained,rewound,badLoss,badRetry>>
Bulk == /\ CanWork("bulk") /\ feature /\ Fault # "split_cursor"
 /\ PublishPage(Page(Start),Start,KeepDeferred)
BeginSplit == /\ Fault = "split_cursor" /\ feature /\ ~scan.active
 /\ Page(Start) # {}
 /\ scan' = [active |-> TRUE, rows |-> Page(Start), a |-> Start, d |-> KeepDeferred]
 /\ UNCHANGED <<produced,retired,cleaned,assigned,committed,mode,jobs,index,
        after,deferred,feature,marker,admission,now,owner,handle,due,born,overdue,
        segments,retried,drained,rewound,badOwner,badRetire,badLoss,badRetry>>
EndSplit == /\ Fault = "split_cursor" /\ scan.active /\ CanWork("bulk")
 /\ PublishPage(scan.rows,scan.a,scan.d)

Timer == /\ feature /\ marker /\ CanWork("control")
 /\ LET D == {r \in Live: mode[r] # "legacy" /\ now >= Birth(r)+OverdueAge}
    IN /\ overdue' = overdue \cup D
       /\ badLoss' = (badLoss \/ (Fault = "timer_loss" /\ D # {}))
 /\ badOwner' = (badOwner \/ (handle["control"] # owner["control"]))
 /\ UNCHANGED <<produced,retired,cleaned,assigned,committed,mode,jobs,index,
        after,deferred,feature,marker,admission,now,owner,handle,due,born,segments,
        retried,drained,rewound,scan,badRetire,badRetry>>
Retry(r) == /\ r \in assigned \ (committed \cup retired)
 /\ assigned' = assigned \ {r} /\ jobs' = jobs \cup {r}
 /\ mode' = [mode EXCEPT ![r] = "retry"]
 /\ due' = [due EXCEPT ![r] = now+1] /\ born' = [born EXCEPT ![r] = now]
 /\ retried' = retried \cup {r}
 /\ UNCHANGED <<produced,retired,cleaned,committed,index,after,deferred,
        feature,marker,admission,now,owner,handle,overdue,segments,drained,rewound,
        scan,badOwner,badRetire,badLoss,badRetry>>
Queued(r) == /\ r \in (jobs \cap Live) \ assigned /\ CanWork("bulk")
 /\ ((now >= due[r] /\ now >= born[r]+BatchAge) \/ Fault = "retry_age")
 /\ assigned' = assigned \cup {r} /\ jobs' = jobs \ {r}
 /\ segments' = segments \cup {{r}}
 /\ badOwner' = (badOwner \/ (handle["bulk"] # owner["bulk"]))
 /\ badRetry' = (badRetry \/ (mode[r] = "retry" /\ (now < due[r] \/ now < born[r]+BatchAge)))
 /\ UNCHANGED <<produced,retired,cleaned,committed,mode,index,after,deferred,
        feature,marker,admission,now,owner,handle,due,born,overdue,retried,drained,
        rewound,scan,badRetire,badLoss>>
Commit(r) == /\ r \in assigned \ committed
 /\ committed' = committed \cup {r} /\ index' = index \ {r}
 /\ drained' = (drained \/ (~admission /\ mode[r] # "legacy"))
 /\ UNCHANGED <<produced,retired,cleaned,assigned,mode,jobs,after,deferred,
        feature,marker,admission,now,owner,handle,due,born,overdue,segments,retried,
        rewound,scan,badOwner,badRetire,badLoss,badRetry>>
Retire(r) == /\ r \in produced \ retired /\ retired' = retired \cup {r}
 /\ UNCHANGED <<produced,cleaned,assigned,committed,mode,jobs,index,after,deferred,
        feature,marker,admission,now,owner,handle,due,born,overdue,segments,retried,
        drained,rewound,scan,badOwner,badRetire,badLoss,badRetry>>
Clean(r) == /\ r \in retired \ cleaned /\ cleaned' = cleaned \cup {r}
 /\ index' = index \ {r} /\ jobs' = jobs \ {r}
 /\ UNCHANGED <<produced,retired,assigned,committed,mode,after,deferred,
        feature,marker,admission,now,owner,handle,due,born,overdue,segments,retried,
        drained,rewound,scan,badOwner,badRetire,badLoss,badRetry>>
Toggle == /\ admission' = ~admission
 /\ feature' = (IF Fault = "disable" /\ admission THEN FALSE ELSE TRUE)
 /\ marker' = (IF Fault = "disable" /\ admission THEN FALSE ELSE TRUE)
 /\ UNCHANGED <<produced,retired,cleaned,assigned,committed,mode,jobs,index,
        after,deferred,now,owner,handle,due,born,overdue,segments,retried,drained,
        rewound,scan,badOwner,badRetire,badLoss,badRetry>>
Tick == /\ now < MaxTime /\ now' = now+1
 /\ UNCHANGED <<produced,retired,cleaned,assigned,committed,mode,jobs,index,
        after,deferred,feature,marker,admission,owner,handle,due,born,overdue,segments,
        retried,drained,rewound,scan,badOwner,badRetire,badLoss,badRetry>>
Takeover(role) == /\ owner[role] = 0 /\ owner' = [owner EXCEPT ![role] = 1]
 /\ UNCHANGED <<produced,retired,cleaned,assigned,committed,mode,jobs,index,
        after,deferred,feature,marker,admission,now,handle,due,born,overdue,segments,
        retried,drained,rewound,scan,badOwner,badRetire,badLoss,badRetry>>
Acquire(role) == /\ handle[role] # owner[role] /\ handle' = [handle EXCEPT ![role] = owner[role]]
 /\ UNCHANGED <<produced,retired,cleaned,assigned,committed,mode,jobs,index,
        after,deferred,feature,marker,admission,now,owner,due,born,overdue,segments,
        retried,drained,rewound,scan,badOwner,badRetire,badLoss,badRetry>>
Next == (\E r \in Records: Admit(r) \/ Retry(r) \/ Queued(r) \/ Commit(r) \/ Retire(r) \/ Clean(r))
 \/ Bulk \/ Timer \/ Toggle \/ Tick \/ BeginSplit \/ EndSplit
 \/ (\E role \in Roles: Takeover(role) \/ Acquire(role))
IndexedSpec == Init /\ [][Next]_vars
TypeOK == /\ produced \subseteq Records /\ retired \subseteq produced /\ cleaned \subseteq retired
 /\ assigned \subseteq produced /\ committed \subseteq assigned /\ jobs \subseteq produced /\ index \subseteq produced
 /\ mode \in [Records -> {"legacy","indexed","retry"}] /\ after \in 0..N /\ deferred \in 0..N
 /\ feature \in BOOLEAN /\ marker \in BOOLEAN /\ admission \in BOOLEAN /\ now \in 0..MaxTime
 /\ owner \in [Roles -> 0..1] /\ handle \in [Roles -> 0..1]
 /\ due \in [Records -> 0..(MaxTime+1)] /\ born \in [Records -> 0..MaxTime]
 /\ overdue \subseteq Records /\ retried \subseteq produced /\ segments \subseteq SUBSET Records
IndexedSafety == /\ index = produced \ (committed \cup cleaned)
 /\ (\A r \in IndexedPending: r > after \/ (deferred # 0 /\ r >= deferred))
 /\ (\A r \in Live \ assigned: mode[r] = "retry" => r \in jobs)
 /\ (\A r \in produced \ (committed \cup cleaned): mode[r] # "legacy" => feature /\ marker)
 /\ (\A S \in segments: Cardinality({Scope(r): r \in S}) = 1)
 /\ ~badOwner /\ ~badRetire /\ ~badLoss /\ ~badRetry
IndexedInvariant == TypeOK /\ IndexedSafety
NoCommittedWitness == committed = {}
NoSparseRecoveryWitness == committed \cap retried = {}
NoDisabledDrainWitness == ~drained
NoRewindWitness == ~rewound
=====================================================================
