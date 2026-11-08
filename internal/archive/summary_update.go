package archive

import "github.com/drost-ai/sentry/internal/store"

// EnableGroupSummariesExperiment batches only group descriptor serialization
// inside each existing archive transaction. Set before serving; default is off.
func (a *Archiver) EnableGroupSummariesExperiment() { a.groupSummaries.Store(true) }
func (a *Archiver) GroupSummariesEnabled() bool     { return a.groupSummaries.Load() }
func (a *Archiver) summaryUpdate(fn func(*store.Tx) error) error {
	return a.st.Update(func(tx *store.Tx) error {
		if a.groupSummaries.Load() {
			return tx.WithGroupSummaryBatch(func() error { return fn(tx) })
		}
		return fn(tx)
	})
}
