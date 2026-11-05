package retention

// EnableCatalogPairsForTest selects the experimental representation in an
// isolated fixture before any worker starts. It is absent from shipped code.
func EnableCatalogPairsForTest(s *Service) { s.catalogPairs = true }
