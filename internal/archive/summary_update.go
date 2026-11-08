package archive

import (
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/store"
)

// EnableGroupSummariesExperiment batches only group descriptor serialization
// inside each existing archive transaction. Set before serving; default is off.
func (a *Archiver) EnableGroupSummariesExperiment() { a.groupSummaries.Store(true) }
func (a *Archiver) GroupSummariesEnabled() bool     { return a.groupSummaries.Load() }
func (a *Archiver) summaryUpdate(fn func(*store.Tx) error) error {
	_, err := a.summaryUpdateCost(fn)
	return err
}
func (a *Archiver) summaryUpdateCost(fn func(*store.Tx) error) (store.Cost, error) {
	return a.st.UpdateCost(func(tx *store.Tx) error {
		if a.groupSummaries.Load() {
			return tx.WithGroupSummaryBatch(func() error { return fn(tx) })
		}
		return fn(tx)
	})
}

// Only the two fixed archive operation labels call this helper. Cost measures
// the final callback through flush/commit, excluding admission/owner checking
// and prior retries. Failed results never enter the committed distribution.
// Failed Cost.Writes may be zero before Store has measured the overlay; these
// are reported Cost fields, not a complete failed-attempt mutation inventory.
func (a *Archiver) measuredSummaryUpdate(committedPhase, failedPhase string, fn func(*store.Tx) error) error {
	record := writerdiag.Enabled()
	cost, err := a.summaryUpdateCost(fn)
	if record {
		phase := committedPhase
		if err != nil {
			phase = failedPhase
		}
		writerdiag.Record(writerdiag.ClassArchive, phase, cost.Hold)
		// Separate final-attempt counters from the aggregate archive class.
		// Native protocol requests and overlay mutations are different units.
		writerdiag.Count(writerdiag.ClassArchive, phase+"_backend_reads", uint64(max(0, cost.Reads)))
		writerdiag.Count(writerdiag.ClassArchive, phase+"_overlay_mutations", uint64(max(0, cost.Writes)))
		writerdiag.Count(writerdiag.ClassArchive, phase+"_native_read_requests", cost.NativeGroups.Reads)
		writerdiag.Count(writerdiag.ClassArchive, phase+"_native_write_requests", cost.NativeGroups.Writes)
	}
	return err
}
