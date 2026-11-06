-------------------- MODULE GroupRetirement --------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Members, Owners, RawOwners, Fault
ASSUME Parameters == /\ Members # {} /\ IsFiniteSet(Members)
                     /\ Owners # {} /\ IsFiniteSet(Owners) /\ RawOwners \subseteq Owners
                     /\ Fault \in {"none","owner","policy","consumer","custody","settlement","exceptions","release","readers","late_join"}
VARIABLES members, closed, sealedMembers, refs, rawCopies, derivedCopies,
          rawRetired, derivedRetired, physical, readers, consumed, archived,
          settled, eligible, generation, prepared, bad
vars == <<members,closed,sealedMembers,refs,rawCopies,derivedCopies,rawRetired,
          derivedRetired,physical,readers,consumed,archived,settled,eligible,generation,prepared,bad>>
AllRefs == UNION {refs[o]: o \in Owners}
RawRefs == UNION {refs[o]: o \in RawOwners}
Init == /\ members={} /\ closed=FALSE /\ sealedMembers={}
        /\ refs=[o \in Owners |-> {}] /\ rawCopies={} /\ derivedCopies={}
        /\ rawRetired=FALSE /\ derivedRetired=FALSE /\ physical=TRUE /\ readers=0
        /\ consumed={} /\ archived={} /\ settled={} /\ eligible=FALSE
        /\ generation=0 /\ prepared=2 /\ bad=FALSE
Publish(m) == /\ (~closed \/ Fault="late_join") /\ ~rawRetired /\ m \notin members
              /\ members'=members \cup {m}
              /\ UNCHANGED <<closed,sealedMembers,refs,rawCopies,derivedCopies,rawRetired,derivedRetired,physical,readers,consumed,archived,settled,eligible,generation,prepared,bad>>
Seal == /\ ~closed /\ members # {} /\ closed'=TRUE /\ sealedMembers'=members
        /\ UNCHANGED <<members,refs,rawCopies,derivedCopies,rawRetired,derivedRetired,physical,readers,consumed,archived,settled,eligible,generation,prepared,bad>>
Protect(o,m) == /\ m \in members /\ m \notin refs[o]
               /\ (~derivedRetired \/ m \in derivedCopies)
               /\ (o \notin RawOwners \/ ~rawRetired \/ m \in rawCopies)
               /\ refs'=[refs EXCEPT ![o]=@ \cup {m}]
               /\ UNCHANGED <<members,closed,sealedMembers,rawCopies,derivedCopies,rawRetired,derivedRetired,physical,readers,consumed,archived,settled,eligible,generation,prepared,bad>>
Release(o,m) == /\ m \in refs[o]
               /\ refs'=(IF Fault="release" THEN [x \in Owners |-> refs[x] \ {m}] ELSE [refs EXCEPT ![o]=@ \ {m}])
               /\ bad'=(bad \/ (Fault="release" /\ \E x \in Owners\{o}: m \in refs[x]))
               /\ UNCHANGED <<members,closed,sealedMembers,rawCopies,derivedCopies,rawRetired,derivedRetired,physical,readers,consumed,archived,settled,eligible,generation,prepared>>
Consume(m) == /\ m \in members\consumed /\ consumed'=consumed \cup {m}
 /\ UNCHANGED <<members,closed,sealedMembers,refs,rawCopies,derivedCopies,rawRetired,derivedRetired,physical,readers,archived,settled,eligible,generation,prepared,bad>>
Archive(m) == /\ m \in members\archived /\ archived'=archived \cup {m}
 /\ UNCHANGED <<members,closed,sealedMembers,refs,rawCopies,derivedCopies,rawRetired,derivedRetired,physical,readers,consumed,settled,eligible,generation,prepared,bad>>
Settle(m) == /\ m \in members\settled /\ settled'=settled \cup {m}
 /\ UNCHANGED <<members,closed,sealedMembers,refs,rawCopies,derivedCopies,rawRetired,derivedRetired,physical,readers,consumed,archived,eligible,generation,prepared,bad>>
Policy == /\ eligible'=~eligible
 /\ UNCHANGED <<members,closed,sealedMembers,refs,rawCopies,derivedCopies,rawRetired,derivedRetired,physical,readers,consumed,archived,settled,generation,prepared,bad>>
Prepare == /\ prepared # generation /\ prepared'=generation
 /\ UNCHANGED <<members,closed,sealedMembers,refs,rawCopies,derivedCopies,rawRetired,derivedRetired,physical,readers,consumed,archived,settled,eligible,generation,bad>>
Takeover == /\ generation=0 /\ generation'=1
 /\ UNCHANGED <<members,closed,sealedMembers,refs,rawCopies,derivedCopies,rawRetired,derivedRetired,physical,readers,consumed,archived,settled,eligible,prepared,bad>>
RetireRaw == /\ closed /\ ~rawRetired /\ prepared # 2
 /\ (prepared=generation \/ Fault="owner") /\ (eligible \/ Fault="policy")
 /\ (members \subseteq consumed \/ Fault="consumer") /\ (members \subseteq archived \/ Fault="custody")
 /\ rawRetired'=TRUE
 /\ rawCopies'=(IF Fault="exceptions" THEN rawCopies ELSE rawCopies \cup RawRefs)
 /\ derivedCopies'=(IF Fault="exceptions" THEN derivedCopies ELSE derivedCopies \cup AllRefs)
 /\ bad'=(bad \/ prepared#generation \/ ~eligible)
 /\ UNCHANGED <<members,closed,sealedMembers,refs,derivedRetired,physical,readers,consumed,archived,settled,eligible,generation,prepared>>
RetireDerived == /\ rawRetired /\ ~derivedRetired /\ prepared=generation /\ eligible
 /\ (members \subseteq settled \/ Fault="settlement")
 /\ derivedRetired'=TRUE
 /\ derivedCopies'=(IF Fault="exceptions" THEN derivedCopies ELSE derivedCopies \cup AllRefs)
 /\ bad'=(bad \/ ~(members \subseteq settled))
 /\ UNCHANGED <<members,closed,sealedMembers,refs,rawCopies,rawRetired,physical,readers,consumed,archived,settled,eligible,generation,prepared>>
BeginRead == /\ ~rawRetired /\ readers=0 /\ readers'=1
 /\ UNCHANGED <<members,closed,sealedMembers,refs,rawCopies,derivedCopies,rawRetired,derivedRetired,physical,consumed,archived,settled,eligible,generation,prepared,bad>>
EndRead == /\ readers=1 /\ readers'=0
 /\ UNCHANGED <<members,closed,sealedMembers,refs,rawCopies,derivedCopies,rawRetired,derivedRetired,physical,consumed,archived,settled,eligible,generation,prepared,bad>>
Collect == /\ rawRetired /\ physical /\ (readers=0 \/ Fault="readers") /\ physical'=FALSE
 /\ UNCHANGED <<members,closed,sealedMembers,refs,rawCopies,derivedCopies,rawRetired,derivedRetired,readers,consumed,archived,settled,eligible,generation,prepared,bad>>
Next == Seal \/ Policy \/ Prepare \/ Takeover \/ RetireRaw \/ RetireDerived \/ BeginRead \/ EndRead \/ Collect
        \/ (\E m \in Members: Publish(m) \/ Consume(m) \/ Archive(m) \/ Settle(m))
        \/ (\E o \in Owners,m \in Members: Protect(o,m) \/ Release(o,m))
Spec == Init /\ [][Next]_vars
TypeOK == /\ members \subseteq Members /\ sealedMembers \subseteq Members /\ closed \in BOOLEAN
 /\ refs \in [Owners -> SUBSET members] /\ rawCopies \subseteq members /\ derivedCopies \subseteq members
 /\ rawRetired \in BOOLEAN /\ derivedRetired \in BOOLEAN /\ physical \in BOOLEAN /\ readers \in 0..1
 /\ consumed \subseteq members /\ archived \subseteq members /\ settled \subseteq members
 /\ eligible \in BOOLEAN /\ generation \in 0..1 /\ prepared \in 0..2 /\ bad \in BOOLEAN
Safety == /\ ~bad /\ (closed => members=sealedMembers)
 /\ (rawRetired => closed /\ members \subseteq consumed /\ members \subseteq archived /\ RawRefs \subseteq rawCopies)
 /\ (derivedRetired => rawRetired /\ AllRefs \subseteq derivedCopies)
 /\ (readers>0 => physical) /\ (~physical => rawRetired)
Invariant == TypeOK /\ Safety
NoRetirementWitness == ~derivedRetired
NoTwoOwnersWitness == ~\E m \in members,o,p \in Owners: o#p /\ m \in refs[o] /\ m \in refs[p]
NoLateCitationWitness == ~(rawRetired /\ ~derivedRetired /\ ~(AllRefs \subseteq derivedCopies))
====================================================================
