package retention

// StepFixedBatchForCostTest isolates per-item query complexity from the
// production scheduler's load-dependent batch sizing. It is compiled only in
// tests and requires a fixture without a concurrently running Metadata worker.
// Scheduling/slow-writer tests continue to call the ordinary adaptive Step.
func (m *Metadata) StepFixedBatchForCostTest(batch int) (MetadataStats, error) {
	if batch < 8 || batch > 256 {
		panic("cost fixture batch outside production limits")
	}
	m.mu.Lock()
	m.batch = batch
	m.mu.Unlock()
	return m.Step()
}
