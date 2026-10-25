// Package targets stores platform-owned target configuration: approved route
// selectors, protected routes and methods, target-wide limits and labeled
// samples. Only admins change it; agents and their grants cannot.
package targets

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const bucket = "target_configs"

// stored is the catalog form of a configuration. Labeled samples can carry
// real header and query values (a benign client's credentials, for
// example), so they are sealed and bound to the target and revision.
type stored struct {
	contract.TargetConfig
	SealedSamples []byte `json:"sealed_samples,omitempty"`
}

func samplesContext(target string, revision int) string {
	return "target-samples/" + target + "/" + strconv.Itoa(revision)
}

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
	var rec stored
	found, err := tx.Get(bucket, target, &rec)
	if err != nil {
		return rec.TargetConfig, err
	}
	if !found {
		return Default(target), nil
	}
	cfg := rec.TargetConfig
	if rec.SealedSamples == nil {
		// Only the one-time catalog upgrade reads the legacy form.
		return cfg, fmt.Errorf("target %s configuration has no sealed samples; the catalog was not upgraded", target)
	}
	data, err := tx.OpenValue(samplesContext(cfg.Target, cfg.Revision), rec.SealedSamples, 1<<22)
	if err != nil {
		return cfg, fmt.Errorf("target %s samples failed authentication: %w", target, err)
	}
	if err := json.Unmarshal(data, &cfg.Samples); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// sealSamples returns the catalog form of cfg, its samples sealed and bound
// to the target and revision.
func sealSamples(tx *store.Tx, cfg contract.TargetConfig) (stored, error) {
	if cfg.Samples == nil {
		cfg.Samples = []contract.CanarySample{}
	}
	data, err := json.Marshal(cfg.Samples)
	if err != nil {
		return stored{}, err
	}
	rec := stored{TargetConfig: cfg}
	rec.Samples = nil
	rec.SealedSamples, err = tx.SealValue(samplesContext(cfg.Target, cfg.Revision), data)
	return rec, err
}

// SealLegacy seals the samples of configurations stored by builds before
// samples were sealed, keeping each configuration's revision. It is part of
// the one-time catalog upgrade, which runs before the platform serves.
func SealLegacy(tx *store.Tx) (int, error) {
	var legacy []contract.TargetConfig
	if err := tx.ForEach(bucket, "", "", func(_ string, raw []byte) error {
		var rec stored
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.SealedSamples == nil {
			legacy = append(legacy, rec.TargetConfig)
		}
		return nil
	}); err != nil {
		return 0, err
	}
	for _, cfg := range legacy {
		rec, err := sealSamples(tx, cfg)
		if err != nil {
			return 0, err
		}
		if err := tx.Put(bucket, cfg.Target, rec); err != nil {
			return 0, err
		}
	}
	return len(legacy), nil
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
	rec, err := sealSamples(tx, cfg)
	if err != nil {
		return cfg, err
	}
	if err := tx.Put(bucket, cfg.Target, rec); err != nil {
		return cfg, err
	}
	return cfg, tx.Audit(contract.AuditEntry{Principal: admin.PrincipalID, Operation: "target.configure", Target: cfg.Target, Outcome: "allowed"})
}
