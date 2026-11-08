package store

// EnableMultiGroupPrefetchExperiment changes only known-positive batch reads.
// Set before serving. Unsupported backends keep their existing operations;
// unknown identities and unresolved archive hints retain global discovery.
func (s *Store) EnableMultiGroupPrefetchExperiment() { s.multiGroupPrefetch.Store(true) }

func (s *Store) MultiGroupPrefetchEnabled() bool { return s.multiGroupPrefetch.Load() }
