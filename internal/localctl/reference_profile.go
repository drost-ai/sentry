package localctl

import (
	"errors"
	"fmt"

	"github.com/drost-ai/sentry/internal/refprofile"
)

// validateReferenceProfile checks a declared reference configuration: every
// setting it fixes must be stated in the profile with the qualified value.
func (p *Profile) validateReferenceProfile() error {
	if p.ReferenceProfile == "" {
		return nil
	}
	if p.ReferenceProfile != refprofile.Name {
		return fmt.Errorf("reference_profile %q is not a supported reference configuration (supported: %s)", p.ReferenceProfile, refprofile.Name)
	}
	pg := p.postgres()
	if p.GroupRetention == nil || p.Metadata == nil || p.Archive == nil || pg == nil || !pg.Compose {
		return fmt.Errorf("reference_profile %s requires group_retention, metadata, archive and a compose-managed PostgreSQL catalog (deploy/reference/%s.json)", refprofile.Name, refprofile.Name)
	}
	s := refprofile.Settings{CustodyRuntime: p.CustodyRuntime, GroupRetention: *p.GroupRetention, Metadata: *p.Metadata, IncidentProtectionSeconds: p.IncidentProtectionSeconds, PostgreSQLProfile: pg.ResourceProfile,
		Archive: refprofile.Archive{SegmentMaxAgeSeconds: p.Archive.SegmentMaxAgeSeconds, OverdueAfterSeconds: p.Archive.OverdueAfterSeconds, EvictLocalAfterSeconds: p.Archive.EvictLocalAfterSeconds}}
	var errs []error
	for _, d := range s.Differences() {
		errs = append(errs, fmt.Errorf("reference_profile %s: %s", refprofile.Name, d))
	}
	return errors.Join(errs...)
}
