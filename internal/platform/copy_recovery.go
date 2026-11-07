package platform

import (
	"fmt"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
)

// These offline commands acquire the same exclusive catalog ownership as
// RecoverAdmin. They do not open archive clients, start workers or contact a
// provider. A serving platform must be stopped first.
func InspectProtectedCopy(cfg *Config, id string) (archive.ProtectedCopyRetry, error) {
	if !contract.ValidEvidenceID(id) {
		return archive.ProtectedCopyRetry{}, fmt.Errorf("invalid evidence ID")
	}
	st, err := OpenStore(cfg, nil)
	if err != nil {
		return archive.ProtectedCopyRetry{}, err
	}
	defer st.Close()
	return archive.InspectProtectedCopy(st, id)
}

func RetryProtectedCopy(cfg *Config, req archive.ProtectedCopyRetry) (archive.ProtectedCopyRetryResult, error) {
	if err := req.Validate(); err != nil {
		return archive.ProtectedCopyRetryResult{}, err
	}
	if cfg.Archive == nil {
		return archive.ProtectedCopyRetryResult{}, fmt.Errorf("no archive is configured; repair the configuration before authorizing another copy")
	}
	st, err := OpenStore(cfg, nil)
	if err != nil {
		return archive.ProtectedCopyRetryResult{}, err
	}
	defer st.Close()
	return archive.RetryProtectedCopy(st, req)
}
