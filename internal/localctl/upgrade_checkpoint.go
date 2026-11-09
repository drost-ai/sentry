package localctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/drost-ai/sentry/internal/durable"
)

// catalogUpgrade is the single forward-only authority for one owned upgrade.
// Release checkpoints cannot authorize an older platform while this operation
// is incomplete or after its observed schema floor has advanced.
type catalogUpgrade struct {
	OldNative          *pidRecord      `json:"old_native,omitempty"`
	OldContainer       string          `json:"old_container,omitempty"`
	ContainerWitness   *ownedContainer `json:"container_witness,omitempty"`
	ConfigSHA          string          `json:"config_sha256"`
	SecretRefsSHA      string          `json:"secret_refs_sha256"`
	Format             string          `json:"format"`
	Operation          string          `json:"operation_id"`
	Installation       string          `json:"installation"`
	Mode               string          `json:"mode"`
	Root               string          `json:"root"`
	PlanDigest         string          `json:"plan_digest"`
	ProfileDigest      string          `json:"profile_digest"`
	CandidateSHA       string          `json:"candidate_sha256"`
	CandidateSchema    int             `json:"candidate_schema"`
	TargetSHA          string          `json:"target_sha256"`
	BootstrapCatalogID string          `json:"bootstrap_catalog_id,omitempty"`
	CatalogID          string          `json:"catalog_id,omitempty"`
	HistorySHA         string          `json:"history_sha256"`
	RuntimeRole        string          `json:"runtime_role"`
	WasRunning         bool            `json:"was_running"`
	Phase              string          `json:"phase"`
	MigrationStarted   bool            `json:"migration_started"`
	OldStartForbidden  bool            `json:"old_start_forbidden"`
	SchemaFloor        int             `json:"schema_floor"`
	ArtifactsReady     bool            `json:"artifacts_ready"`
	FinalOwnedSHA      string          `json:"final_owned_sha256,omitempty"`
}

const catalogUpgradeFormat = "drost.sentry.catalog-upgrade.v1"

func upgradePath(p *Profile) string { return filepath.Join(p.Layout().Root, "catalog-upgrade.json") }
func loadCatalogUpgrade(p *Profile) (*catalogUpgrade, error) {
	data, err := os.ReadFile(upgradePath(p))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var u catalogUpgrade
	if err := json.Unmarshal(data, &u); err != nil {
		return nil, err
	}
	root, err := canonicalOperationRoot(p)
	if err != nil {
		return nil, err
	}
	if u.Format != catalogUpgradeFormat || u.Operation == "" || u.Installation != p.Installation || u.Mode != p.Mode || u.Root != filepath.Clean(root) {
		return nil, errors.New("catalog upgrade checkpoint belongs to another installation")
	}
	if u.CandidateSchema < 1 || u.SchemaFloor < 0 || u.SchemaFloor > u.CandidateSchema || u.TargetSHA == "" || u.HistorySHA == "" || u.CandidateSHA == "" {
		return nil, errors.New("invalid catalog upgrade checkpoint")
	}
	switch u.Phase {
	case "stop_intent", "stopped":
		if u.MigrationStarted || u.ArtifactsReady {
			return nil, errors.New("catalog checkpoint has impossible pre-migration phase")
		}
	case "migration_started", "migrated", "artifacts_ready", "started", "complete":
		if !u.MigrationStarted || !u.OldStartForbidden {
			return nil, errors.New("catalog checkpoint lost its migration fence")
		}
	default:
		return nil, errors.New("unknown catalog upgrade phase")
	}
	if u.Mode == ModeCompose && u.Phase != "complete" && u.OldContainer != "" && (u.ContainerWitness == nil || u.ContainerWitness.Format != containerWitnessFormat || u.ContainerWitness.ID != u.OldContainer) {
		return nil, errors.New("unfinished catalog upgrade has a legacy or invalid container witness; checkpoint and schema floor were preserved, no automatic stop/migration/start is authorized")
	}
	if u.ArtifactsReady && (u.FinalOwnedSHA == "" || u.Phase == "migration_started" || u.Phase == "migrated") {
		return nil, errors.New("invalid catalog artifact readiness")
	}
	if u.MigrationStarted && !u.OldStartForbidden {
		return nil, errors.New("catalog upgrade lost its old-artifact start fence")
	}
	return &u, nil
}

// Save publishes only after file content AND its directory entry are durable.
// An error is not proof the rename did not happen; callers reconcile the file
// and actual database before any process or migration effect on a retry.
func (u *catalogUpgrade) save(p *Profile) error {
	path := upgradePath(p)
	root, err := canonicalOperationRoot(p)
	if err != nil {
		return err
	}
	if u.Format != catalogUpgradeFormat || u.Installation != p.Installation || u.Mode != p.Mode || u.Root != filepath.Clean(root) {
		return errors.New("refused foreign catalog upgrade checkpoint")
	}
	data, err := json.MarshalIndent(u, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(filepath.Dir(path), ".catalog-upgrade-*.pending")
	if err != nil {
		return err
	}
	tmp := f.Name()
	published := false
	defer func() {
		f.Close()
		if !published {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := durable.Push([]*os.File{f}); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	published = true
	if err := durable.SyncDirs([]string{filepath.Dir(path)}); err != nil {
		return fmt.Errorf("catalog upgrade checkpoint durability not confirmed: %w", err)
	}
	return nil
}
