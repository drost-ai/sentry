package platform

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/migrate"
)

// Deployment preflight and key initialization (E03 SC-13). drostctl links
// neither the catalog drivers nor the archive or key packages; apply runs
// these through the platform binary before anything starts.

// PreflightReport is what preflight checked (never secrets).
type PreflightReport struct {
	Catalog       string                 `json:"catalog"`
	Archive       string                 `json:"archive,omitempty"`
	ArchiveBucket *objstore.BucketReport `json:"archive_bucket,omitempty"`
	Keys          []string               `json:"keys,omitempty"`
	Problems      []string               `json:"problems"`
}

// InitArchiveKeys creates the local key rings the configuration names (an
// existing ring is kept: keys are never replaced or removed here).
func InitArchiveKeys(cfg *Config) ([]string, error) {
	if cfg.Archive == nil {
		return nil, nil
	}
	var out []string
	for _, k := range []*ArchiveKeysConfig{&cfg.Archive.Keys, cfg.Archive.PreservationKeys} {
		if k == nil || k.Provider != "local" {
			continue
		}
		dir := cfg.Path(k.LocalRingDir)
		if l, err := keys.OpenLocal(dir); err == nil {
			out = append(out, "kept "+l.KeyRef())
			continue
		}
		if _, err := keys.AddLocalKey(dir); err != nil {
			return out, err
		}
		l, err := keys.OpenLocal(dir)
		if err != nil {
			return out, err
		}
		out = append(out, "created "+l.KeyRef())
	}
	return out, nil
}

// Preflight checks a stopped installation's dependencies before start:
// the catalog is reachable and at a schema this build serves (or empty and
// migrated), the archive bucket is compatible, and the key providers
// answer. This stopped-catalog check acquires runtime catalog ownership;
// use PreflightArchive and InspectCatalog for online upgrade prerequisites.
func Preflight(cfg *Config) PreflightReport {
	rep := PreflightReport{Problems: []string{}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	db, err := openCatalog(cfg, nil)
	switch {
	case err != nil:
		rep.Problems = append(rep.Problems, "catalog: "+err.Error())
	case db == nil:
		rep.Catalog = "bbolt (state directory " + cfg.Path(cfg.StateDir) + ")"
	default:
		rep.Catalog = db.Describe().Kind + " " + db.Describe().Location + "; " + db.Describe().Durability
		if _, err := migrate.Entries(ctx, db); err != nil {
			rep.Problems = append(rep.Problems, "catalog read: "+err.Error())
		}
		db.Close()
	}
	preflightArchive(ctx, cfg, &rep)
	return rep
}

// Err summarizes the report's problems.
func (r PreflightReport) Err() error {
	if len(r.Problems) == 0 {
		return nil
	}
	return errors.New("preflight failed: " + strings.Join(r.Problems, "; "))
}

// PreflightArchive checks archive/key dependencies without opening the catalog.
// It can run while the old platform owns its database. Local archive setup may
// initialize its own directory; this function never takes catalog ownership.
func PreflightArchive(cfg *Config) PreflightReport {
	rep := PreflightReport{Catalog: "not opened: archive/key preflight only", Problems: []string{}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	preflightArchive(ctx, cfg, &rep)
	return rep
}
func preflightArchive(ctx context.Context, cfg *Config, rep *PreflightReport) {
	if cfg.Archive != nil {
		if rt, err := archiveStores(ctx, cfg); err != nil {
			rep.Problems = append(rep.Problems, "archive: "+err.Error())
		} else {
			rep.Archive = fmt.Sprintf("%s adapter: bucket versioning %s, object lock %v, %d lifecycle rules", rt.Kind, rt.Preflight.Versioning, rt.Preflight.ObjectLock, len(rt.Preflight.Lifecycle))
			rep.ArchiveBucket = &rt.Preflight
		}
		for name, k := range map[string]*ArchiveKeysConfig{"archive keys": &cfg.Archive.Keys, "preservation keys": cfg.Archive.PreservationKeys} {
			if k == nil {
				continue
			}
			prov, err := cfg.keyProvider(ctx, *k)
			if err != nil {
				rep.Problems = append(rep.Problems, name+": "+err.Error())
				continue
			}
			rep.Keys = append(rep.Keys, name+": "+prov.Kind()+" "+prov.KeyRef())
		}
	}
}
