package localctl

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
)

// This DTO is the candidate CLI's non-owning report; localctl does not link a
// database driver. Observations never replace migrate-catalog's real DB fence.
type upgradeInspection struct {
	Installation     string `json:"installation"`
	HistorySHA       string `json:"history_sha256"`
	Schema           string `json:"schema"`
	Current          int    `json:"current_version"`
	Supported        int    `json:"supported_version"`
	NeedsMigration   bool   `json:"needs_migration"`
	TargetSHA        string `json:"target_sha256"`
	CatalogID        string `json:"catalog_id"`
	OwnerLeaseActive bool   `json:"owner_lease_active"`
	RuntimeSessions  int    `json:"runtime_sessions"`
}

type upgradeDriver struct {
	CandidateSHA     string
	ConfigSHA        string
	SecretRefsSHA    string
	Preflight        func() error
	Inspect          func() (upgradeInspection, error)
	Capture          func() (*pidRecord, string, bool, error)
	ContainerWitness func(string) (*ownedContainer, error)
	Stop             func(*catalogUpgrade) error
	Migrate          func() error
}

// prepareCatalogUpgrade runs only while the profile operation lock is held.
// It stops at migrated: callers must finish keys/config/Owned before enabling
// the pinned candidate's start. A failed command never implies schema rollback.
func prepareCatalogUpgrade(p *Profile, planDigest string, d upgradeDriver) (*catalogUpgrade, error) {
	status, err := d.Inspect()
	if err != nil {
		return nil, err
	}
	if status.Installation != "" && status.Installation != p.Installation {
		return nil, errors.New("catalog belongs to another installation; nothing was stopped")
	}
	if status.Supported < status.Current {
		return nil, errors.New("candidate cannot read the current catalog schema")
	}
	if d.Preflight != nil {
		if err := d.Preflight(); err != nil {
			return nil, err
		}
	}
	u, err := loadCatalogUpgrade(p)
	if err != nil {
		return nil, err
	}
	if u != nil {
		if u.TargetSHA != status.TargetSHA || u.HistorySHA != status.HistorySHA || u.RuntimeRole != p.postgres().RuntimeRole {
			return nil, errors.New("catalog target, restore history or runtime role differs from the recorded upgrade")
		}
		if u.CatalogID != status.CatalogID {
			if u.CatalogID == "" && u.BootstrapCatalogID != "" && status.CatalogID == u.BootstrapCatalogID && status.Installation == p.Installation {
				u.CatalogID = status.CatalogID
				if err := u.save(p); err != nil {
					return nil, err
				}
			} else {
				return nil, errors.New("catalog identity differs from the recorded upgrade")
			}
		}
		if status.Supported < u.SchemaFloor || status.Current < u.SchemaFloor {
			return nil, errors.New("catalog or candidate is below the irreversible upgrade floor")
		}
	}
	if !status.NeedsMigration && status.CatalogID != "" && (u == nil || u.Phase == "complete") {
		// Same-schema apply may refresh grants under the existing backend
		// protocol, but never stops a serving platform.
		if err := ensureBootstrapIdentity(p, status.CatalogID); err != nil {
			return nil, err
		}
		return nil, d.Migrate()
	}
	if u == nil || u.Phase == "complete" {
		old, container, running, err := d.Capture()
		if err != nil {
			return nil, err
		}
		if !running && status.OwnerLeaseActive {
			return nil, errors.New("an unmanaged platform owns the catalog; nothing was stopped")
		}
		root, err := canonicalOperationRoot(p)
		if err != nil {
			return nil, err
		}
		u = &catalogUpgrade{Format: catalogUpgradeFormat, Operation: contract.NewID("wk"), Installation: p.Installation, Mode: p.Mode, Root: filepath.Clean(root), PlanDigest: planDigest, ProfileDigest: p.Digest(), CandidateSHA: d.CandidateSHA, CandidateSchema: status.Supported, TargetSHA: status.TargetSHA, CatalogID: status.CatalogID, HistorySHA: status.HistorySHA, RuntimeRole: p.postgres().RuntimeRole, WasRunning: running, Phase: "stop_intent", SchemaFloor: status.Current, OldNative: old, OldContainer: container, ConfigSHA: d.ConfigSHA, SecretRefsSHA: d.SecretRefsSHA}
		u.BootstrapCatalogID = status.CatalogID
		if u.BootstrapCatalogID == "" {
			u.BootstrapCatalogID = contract.NewID("ct")
		}
		if container != "" && d.ContainerWitness != nil {
			u.ContainerWitness, err = d.ContainerWitness(container)
			if err != nil {
				return nil, err
			}
		}
		if p.Mode == ModeCompose && container != "" && (u.ContainerWitness == nil || u.ContainerWitness.Format != containerWitnessFormat || u.ContainerWitness.ID != container) {
			return nil, errors.New("owned Compose stop requires a current canonical container witness")
		}
		if err := u.save(p); err != nil {
			return nil, err
		}
	} else if u.CandidateSHA != d.CandidateSHA || u.ConfigSHA != d.ConfigSHA || u.SecretRefsSHA != d.SecretRefsSHA || u.ProfileDigest != p.Digest() || u.CandidateSchema != status.Supported {
		return nil, errors.New("candidate/config/credential references changed during unfinished catalog upgrade")
	}
	if err := ensureBootstrapIdentity(p, u.BootstrapCatalogID); err != nil {
		return nil, err
	}
	if u.Phase == "stop_intent" {
		if u.WasRunning {
			if err := d.Stop(u); err != nil {
				return nil, err
			}
		}
		u.Phase = "stopped"
		if err := u.save(p); err != nil {
			return nil, err
		}
	}
	if u.Phase == "stopped" || u.Phase == "migration_started" {
		u.Phase = "migration_started"
		u.MigrationStarted = true
		u.OldStartForbidden = true
		u.SchemaFloor = max(u.SchemaFloor, status.Current)
		if err := u.save(p); err != nil {
			return nil, err
		}
		if err := d.Migrate(); err != nil {
			return nil, fmt.Errorf("migration unfinished; old platform remains stopped: %w", err)
		}
		after, err := d.Inspect()
		if err != nil {
			return nil, err
		}
		if after.TargetSHA != u.TargetSHA || after.HistorySHA != u.HistorySHA || after.Current != u.CandidateSchema {
			return nil, errors.New("post-migration target/history/schema did not match the recorded operation")
		}
		u.SchemaFloor = after.Current
		u.Phase = "migrated"
		if err := u.save(p); err != nil {
			return nil, err
		}
	}
	return u, nil
}

// The random identity is persisted in the operation before a candidate can
// initialize it. Store writes it atomically with installation/key/schema, so a
// later exact match proves bootstrap even if the process exited before reply.
func ensureBootstrapIdentity(p *Profile, id string) error {
	if !contract.ValidID("ct", id) {
		return errors.New("upgrade has no valid bootstrap identity")
	}
	path := filepath.Join(p.Layout().SecretsPlatform, "catalog-bootstrap.id")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if data, err := os.ReadFile(path); err == nil {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return errors.New("bootstrap identity must be an owner-only regular file")
		}
		if strings.TrimSpace(string(data)) != id {
			return errors.New("bootstrap identity file differs from catalog upgrade")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeFile(path, []byte(id+"\n"), 0600, false)
}
