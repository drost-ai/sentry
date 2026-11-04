----------------------- MODULE CatalogLanesProof -----------------------
EXTENDS CatalogLanes, CatalogProof, TLAPS
Good == Fault = "none" /\ LaneFault = "none"

THEOREM LaneInitialization == LaneInit => LaneInvariant
BY Initialization, LaneParameters, Parameters, SMT
   DEF LaneInit, Init, LaneInvariant, LaneType, Lanes, Allowed, Ops

THEOREM BeginKeepsTypes ==
 ASSUME NEW l \in Lanes, NEW e \in Records, NEW op \in Allowed[l],
        LaneInvariant, Begin(l,e,op)
 PROVE LaneType'
BY LaneParameters, Parameters, SMT
 DEF Begin, LaneInvariant, LaneType, InductiveInvariant, TypeOK, CheckpointPrefix,
     Lanes, Allowed, Ops, vars, Ready

THEOREM BeginRefines ==
 \A l \in Lanes, e \in Records, op \in Ops: Begin(l,e,op) => UNCHANGED vars
BY DEF Begin

THEOREM CommitRefines ==
 ASSUME NEW l \in Lanes, Good, LaneInvariant, Commit(l)
 PROVE Next
BY SMT DEF Good, LaneInvariant, LaneType, Commit, Perform, Next, RecordStep, Prune,
           InductiveInvariant, TypeOK

THEOREM CommitKeepsTypes ==
 ASSUME NEW l \in Lanes, Good, LaneInvariant, Commit(l),
        InductiveInvariant', head' >= head, owner' >= owner
 PROVE LaneType'
BY LaneParameters, Parameters, SMT
 DEF LaneInvariant, LaneType, Commit, Clear, Lanes, Allowed, Ops, InductiveInvariant, TypeOK

THEOREM AbortRefines ==
 \A l \in Lanes: Good /\ Abort(l) => UNCHANGED vars
BY SMT DEF Good, Abort

THEOREM AbortKeepsTypes ==
 \A l \in Lanes: Good /\ LaneInvariant /\ Abort(l) => LaneType'
BY LaneParameters, Parameters, SMT
 DEF Good, LaneInvariant, LaneType, Abort, Clear, Lanes, Allowed, Ops,
     InductiveInvariant, TypeOK, vars

THEOREM CrashRefines == Crash => UNCHANGED vars
BY DEF Crash

THEOREM CrashKeepsTypes == LaneInvariant /\ Crash => LaneType'
BY LaneParameters, Parameters, SMT
 DEF LaneInvariant, LaneType, Crash, Lanes, Allowed, Ops, InductiveInvariant, TypeOK, vars

THEOREM OutsideRefines == Outside => Next
BY SMT DEF Outside, Next

THEOREM OutsideKeepsTypes ==
 LaneInvariant /\ Outside /\ InductiveInvariant' /\ head' >= head /\ owner' >= owner => LaneType'
BY SMT DEF Outside, lanevars, LaneInvariant, LaneType, InductiveInvariant, TypeOK

THEOREM LaneStepInvariant ==
 ASSUME Good, LaneInvariant, LaneNext PROVE LaneInvariant'
 <1>1. CASE \E l \in Lanes: \E e \in Records, op \in Allowed[l]: Begin(l,e,op)
   BY <1>1, BeginKeepsTypes, BeginRefines, StutterPreserves, SMT
      DEF LaneInvariant, Allowed, Ops, Lanes
 <1>2. CASE \E l \in Lanes: Commit(l)
   BY <1>2, CommitRefines, CommitKeepsTypes, EveryStepPreserves, CountersMonotonic, SMT
      DEF Good, LaneInvariant, InductiveInvariant
 <1>3. CASE \E l \in Lanes: Abort(l)
   BY <1>3, AbortRefines, AbortKeepsTypes, StutterPreserves, SMT DEF LaneInvariant
 <1>4. CASE Crash
   BY <1>4, CrashRefines, CrashKeepsTypes, StutterPreserves, SMT DEF LaneInvariant
 <1>5. CASE Outside
   BY <1>5, OutsideRefines, OutsideKeepsTypes, EveryStepPreserves, CountersMonotonic, SMT
      DEF Good, LaneInvariant, InductiveInvariant
 <1> QED BY <1>1, <1>2, <1>3, <1>4, <1>5 DEF LaneNext

StrongLaneInvariant == Good /\ LaneInvariant
THEOREM StrongLaneInit == Good /\ LaneInit => StrongLaneInvariant
BY LaneInitialization, SMT DEF StrongLaneInvariant

THEOREM StrongLaneStep ==
 StrongLaneInvariant /\ [LaneNext]_allvars => StrongLaneInvariant'
BY LaneStepInvariant, SMT
 DEF StrongLaneInvariant, Good, allvars, vars, lanevars, LaneInvariant, LaneType,
     InductiveInvariant, TypeOK, JournalOrder, CheckpointPrefix, Custody

THEOREM LaneStrongInvariance == Good /\ LaneSpec => []StrongLaneInvariant
BY StrongLaneInit, StrongLaneStep, PTL DEF LaneSpec

THEOREM LaneInvariance == Good /\ LaneSpec => []LaneInvariant
BY LaneStrongInvariance, PTL DEF StrongLaneInvariant

THEOREM LaneInitRefines == LaneInit => Init
BY DEF LaneInit

THEOREM LaneStepRefines == Good /\ LaneInvariant /\ [LaneNext]_allvars => [Next]_vars
BY BeginRefines, CommitRefines, AbortRefines, CrashRefines, OutsideRefines, SMT
 DEF LaneNext, allvars, LaneInvariant, Allowed, Ops, Lanes

THEOREM LaneRefinement == Good /\ LaneSpec => Spec
BY LaneInitRefines, LaneStrongInvariance, LaneStepRefines, PTL
 DEF LaneSpec, Spec, StrongLaneInvariant

THEOREM LaneSafetyTheorem == Good /\ LaneSpec => []Safety
BY CoreSafety, LaneRefinement, PTL DEF Good
=======================================================================
