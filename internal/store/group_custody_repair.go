package store

// RepairNativeCustodyQueues rebuilds a bounded page of work accelerators from
// authenticated current group authority. It never cancels claims, adopts an
// object or changes coverage. The caller persists next until the page cycle
// finishes, then waits before starting another cycle.
func (t *Tx) RepairNativeCustodyQueues(after string, limit int, authorize func(*Tx) error) (next string, err error) {
	if authorize == nil {
		return "", ErrIntegrity
	}
	if err := authorize(t); err != nil {
		return "", err
	}
	finished := false
	defer func() {
		if !finished || err != nil {
			if err != nil {
				t.fail(err)
			} else {
				t.fail(ErrIntegrity)
			}
		}
	}()
	groups, err := t.EvidenceGroups(after, limit)
	if err != nil {
		return "", err
	}
	set := func(bucket, key string, want []byte) error {
		got := t.GetRaw(bucket, key)
		if t.err != nil {
			return t.err
		}
		if want == nil {
			if got == nil {
				return nil
			}
			return t.Delete(bucket, key)
		}
		if string(got) == string(want) {
			return nil
		}
		return t.PutRaw(bucket, key, want)
	}
	for _, info := range groups {
		g, err := t.EvidenceGroup(info.ID)
		if err != nil {
			return "", err
		}
		if g == nil {
			return "", ErrIntegrity
		}
		if !g.SealedCustody() {
			continue
		}
		if g.RawRetiredAt != nil || g.DerivedRetiredAt != nil {
			for bucket, key := range map[string]string{
				nativeCustodySealQueue:    g.ID,
				nativeCustodyReadyQueue:   g.ID,
				nativeCustodyOverdueQueue: TimeKey(nativeGroupOverdueDue(g)) + "\x00" + g.ID,
			} {
				if err := set(bucket, key, nil); err != nil {
					return "", err
				}
			}
			continue
		}
		if !g.Closed || g.SealedAt == nil {
			continue
		}
		var stored GroupCustodySeal
		found, err := t.sealGet(g.ID, "head/"+g.ID, &stored)
		if err != nil {
			return "", err
		}
		if !found {
			var v groupCoverageState
			active, err := t.coverageGet(g.ID, coverageStateKey(g.ID), &v)
			if err != nil {
				return "", err
			}
			if active {
				return "", ErrIntegrity
			}
			if err := set(nativeCustodySealQueue, g.ID, []byte("1")); err != nil {
				return "", err
			}
			if err := set(nativeCustodyReadyQueue, g.ID, nil); err != nil {
				return "", err
			}
			continue
		}
		h, err := t.GroupCustodySeal(g.ID)
		if err != nil {
			return "", err
		}
		v, err := t.custodyCoverage(h)
		if err != nil {
			return "", err
		}
		if err := set(nativeCustodySealQueue, g.ID, nil); err != nil {
			return "", err
		}
		var ready []byte
		if v.NextCell < len(h.PageDigests) {
			ready = []byte("1")
		}
		if err := set(nativeCustodyReadyQueue, g.ID, ready); err != nil {
			return "", err
		}
		key := TimeKey(nativeGroupOverdueDue(g)) + "\x00" + g.ID
		if v.Committed+v.Excluded == g.Count {
			if err := set(nativeCustodyOverdueQueue, key, nil); err != nil {
				return "", err
			}
		} else if t.GetRaw(nativeCustodyOverdueQueue, key) == nil {
			if err := t.scheduleNativeOverdue(g); err != nil {
				return "", err
			}
		}
	}
	if len(groups) == limit {
		next = groups[len(groups)-1].ID
	}
	finished = true
	return next, t.err
}
