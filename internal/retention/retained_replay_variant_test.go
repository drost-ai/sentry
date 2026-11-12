//go:build retentionreplay

package retention

// Variant hooks: a build of another retention.go replaces this file.
func replaySetWarm(*Service, bool) {}
func replayWarm(*Service) bool     { return false }
func replayBatch(st Stats, phase string) int {
	if phase == KindDerived {
		return st.DerivedSelectionBatch
	}
	return st.SelectionBatch
}
