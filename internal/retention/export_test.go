package retention

// EnableCatalogPairsForTest selects the experimental representation in an
// isolated fixture before any worker starts. It is absent from shipped code.
func EnableCatalogPairsForTest(s *Service) { s.catalogPairs = true }

// SetMetadataBatchForTest selects a supported adaptive batch before a pass.
func SetMetadataBatchForTest(m *Metadata, n int) {
	if n < 8 || n > 256 {
		panic("test metadata batch outside supported range")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.batch = n
}
