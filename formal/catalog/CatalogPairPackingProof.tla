------------------ MODULE CatalogPairPackingProof ------------------
EXTENDS CatalogPairPacking, TLAPS

THEOREM RawRoundTrip == Decode(Packed, "raw") = Intent("raw", RawID, RawCreated, RawUpdated)
BY SMT DEF Decode, Packed, Outcome, Intent, None, Some
THEOREM DerivedRoundTrip == Decode(Packed, "derived") = Intent("derived", DerivedID, DerivedCreated, DerivedUpdated)
BY SMT DEF Decode, Packed, Outcome, Intent, None, Some
THEOREM RemovingRawKeepsDerived ==
 /\ Decode(RemoveRaw(Packed), "raw") = None
 /\ Decode(RemoveRaw(Packed), "derived") = Intent("derived", DerivedID, DerivedCreated, DerivedUpdated)
BY SMT DEF Decode, Packed, Outcome, Intent, None, Some, RemoveRaw
THEOREM RemovingDerivedKeepsRaw ==
 /\ Decode(RemoveDerived(Packed), "derived") = None
 /\ Decode(RemoveDerived(Packed), "raw") = Intent("raw", RawID, RawCreated, RawUpdated)
BY SMT DEF Decode, Packed, Outcome, Intent, None, Some, RemoveDerived
=====================================================================
