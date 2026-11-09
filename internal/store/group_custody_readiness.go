package store

// GroupCustodyReady conservatively proves a wholly committed, unexcluded
// group using the authenticated aggregate partition used by raw retirement. It is diagnostic proof of custody readiness, not authorization
// to delete: any excluded member excludes the whole group from this diagnostic.
// Policy, protection, consumer/source floors and ownership must still
// be checked by the actual retirement transaction. An unfinished seal is not
// ready; corruption of a published seal/coverage remains an error.
func (t *Tx) GroupCustodyReady(id string) (bool, error) {
	var head GroupCustodySeal
	found, err := t.sealGet(id, "head/"+id, &head)
	if err != nil {
		return false, err
	}
	if !found {
		var active groupCoverageState
		exists, err := t.coverageGet(id, coverageStateKey(id), &active)
		if err != nil {
			return false, err
		}
		if exists {
			return false, ErrIntegrity
		}
		return false, nil
	}
	h, err := t.GroupCustodySeal(id)
	if err != nil {
		return false, err
	}
	state, err := t.custodyCoverage(h)
	if err != nil {
		return false, err
	}
	return state.Committed == h.Count && state.Excluded == 0, nil
}
