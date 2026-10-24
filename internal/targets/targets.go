// Package targets stores platform-owned target configuration: approved route
// selectors, protected routes and methods, target-wide limits and labeled
// samples. Only admins change it; agents and their grants cannot.
package targets

import (
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const bucket = "target_configs"

// Default returns the configuration used before an admin sets one: no
// approved routes, nothing protected and conservative limits.
func Default(target string) contract.TargetConfig {
	return contract.TargetConfig{
		Format: contract.FormatTargetConfig, Target: target, Revision: 0,
		Routes: []contract.RouteDef{}, ProtectedRoutes: []contract.RouteDef{}, Samples: []contract.CanarySample{},
		Limits: contract.TargetLimits{
			MaxActiveControls: 8, MaxActionsPerHour: 60, MaxTotalImpactFraction: 0.5,
			MinBaselineSamples: 5, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000,
		},
		CaptureFailure: contract.CaptureAvailabilityPreferred,
	}
}

// Get returns the current configuration (or the default) inside tx.
func Get(tx *store.Tx, target string) (contract.TargetConfig, error) {
	var cfg contract.TargetConfig
	found, err := tx.Get(bucket, target, &cfg)
	if err != nil {
		return cfg, err
	}
	if !found {
		return Default(target), nil
	}
	return cfg, nil
}

// Exists reports whether an admin has configured target.
func Exists(tx *store.Tx, target string) bool { return tx.GetRaw(bucket, target) != nil }

// Put replaces the configuration with optimistic concurrency: cfg.Revision
// must equal the current revision; the stored revision is incremented.
func Put(tx *store.Tx, admin contract.Principal, cfg contract.TargetConfig) (contract.TargetConfig, error) {
	current, err := Get(tx, cfg.Target)
	if err != nil {
		return cfg, err
	}
	if cfg.Revision != current.Revision {
		return cfg, contract.Errorf(contract.ErrConflict, "target configuration revision %d is not current (current is %d)", cfg.Revision, current.Revision)
	}
	cfg.Revision = current.Revision + 1
	cfg.UpdatedAt = tx.Store().Now()
	cfg.UpdatedBy = admin.PrincipalID
	if cfg.Routes == nil {
		cfg.Routes = []contract.RouteDef{}
	}
	if cfg.ProtectedRoutes == nil {
		cfg.ProtectedRoutes = []contract.RouteDef{}
	}
	if cfg.Samples == nil {
		cfg.Samples = []contract.CanarySample{}
	}
	if err := tx.Put(bucket, cfg.Target, cfg); err != nil {
		return cfg, err
	}
	return cfg, tx.Audit(contract.AuditEntry{Principal: admin.PrincipalID, Operation: "target.configure", Target: cfg.Target, Outcome: "allowed"})
}
