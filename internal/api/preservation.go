package api

import "github.com/drost-ai/sentry/internal/contract"

// PreservationService runs preservation jobs (E03 SC-11).
type PreservationService interface {
	Create(p contract.Principal, req contract.PreservationRequest) (contract.PreservationJob, error)
	Get(p contract.Principal, id string) (contract.PreservationJob, error)
}

// RegisterPreservation installs the preservation routes; svc is nil when
// no preservation key provider is configured.
func (s *Server) RegisterPreservation(svc PreservationService) {
	unavailable := func(*Call) (any, error) {
		return nil, contract.Errorf(contract.ErrCapabilityUnavailable, "preservation needs an archive and a separate preservation key provider (archive.preservation_keys)")
	}
	if svc == nil {
		s.Handle("createPreservation", unavailable)
		s.Handle("getPreservation", unavailable)
		return
	}
	s.Handle("createPreservation", func(c *Call) (any, error) {
		var req contract.PreservationRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return svc.Create(c.Principal, req)
	})
	s.Handle("getPreservation", func(c *Call) (any, error) { return svc.Get(c.Principal, c.Param("job_id")) })
}
