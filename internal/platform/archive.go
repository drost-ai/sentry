package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/awsconf"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/keys/awskms"
)

// ArchiveConfig (E03) enables archival of locally durable records into
// encrypted segments (docs/e03-custody-contract.md section 8). Absent, the
// platform has no archive and records stay local_only.
type ArchiveConfig struct {
	ExperimentalIndexedWork bool              `json:"experimental_indexed_work,omitempty"`
	Adapter                 string            `json:"adapter"` // local | s3
	Class                   string            `json:"class,omitempty"`
	Local                   *LocalArchive     `json:"local,omitempty"`
	S3                      *S3Archive        `json:"s3,omitempty"`
	Keys                    ArchiveKeysConfig `json:"keys"`
	// PreservationKeys (optional) is the separate key provider preserved
	// copies are wrapped by (never the routine one); preservation is
	// unavailable without it.
	PreservationKeys *ArchiveKeysConfig `json:"preservation_keys,omitempty"`

	SegmentMaxBytes      int64 `json:"segment_max_bytes,omitempty"`
	SegmentMaxRecords    int   `json:"segment_max_records,omitempty"`
	SegmentMaxAgeSeconds int   `json:"segment_max_age_s,omitempty"`
	MultipartThreshold   int64 `json:"multipart_threshold,omitempty"`
	OverdueAfterSeconds  int   `json:"overdue_after_s,omitempty"`
	// EvictLocalAfterSeconds (optional) removes a record's local bytes this
	// long after its archive commitment; reads then go to the archive.
	// Absent keeps local copies until retention.
	EvictLocalAfterSeconds int `json:"evict_local_after_s,omitempty"`
	// LostRecheckSeconds is how often a confirmed_lost record is checked
	// for a restored local copy (default 3600).
	LostRecheckSeconds int `json:"lost_recheck_s,omitempty"`
	// Trace (diagnostics) appends each committed segment's timing, sizes
	// and cumulative object-store and key-provider request counts to
	// archive-trace.jsonl in the state directory. It holds no evidence
	// content, keys or object names beyond segment IDs.
	Trace bool `json:"trace,omitempty"`
}

// LocalArchive is the local versioned archive directory (engineering).
type LocalArchive struct {
	Dir string `json:"dir"`
}

// S3Archive is the S3 adapter's bucket, prefix and per-role credentials.
// Endpoint, when set, is a test-only protocol fixture.
type S3Archive struct {
	Bucket   string          `json:"bucket"`
	Prefix   string          `json:"prefix"`
	Region   string          `json:"region"`
	Endpoint string          `json:"endpoint,omitempty"`
	Writer   AWSCredentials  `json:"writer"`
	Reader   AWSCredentials  `json:"reader"`
	Deleter  *AWSCredentials `json:"deleter,omitempty"`
}

// AWSCredentials select one role's credentials (values stay in files).
type AWSCredentials struct {
	Source  string `json:"credentials"` // default | static_file
	File    string `json:"credentials_file,omitempty"`
	RoleARN string `json:"role_arn,omitempty"`
}

// ArchiveKeysConfig selects the payload key provider.
type ArchiveKeysConfig struct {
	Provider        string        `json:"provider"` // local | aws-kms
	LocalRingDir    string        `json:"local_ring_dir,omitempty"`
	AWSKMS          *AWSKMSConfig `json:"aws_kms,omitempty"`
	CacheEntries    *int          `json:"cache_entries,omitempty"`
	CacheTTLSeconds *int          `json:"cache_ttl_s,omitempty"`
}

// AWSKMSConfig is the customer key and the credentials that use it.
type AWSKMSConfig struct {
	KeyARN      string         `json:"key_arn"`
	Region      string         `json:"region"`
	Endpoint    string         `json:"endpoint,omitempty"`
	Credentials AWSCredentials `json:"credentials"`
}

func (k ArchiveKeysConfig) validate(name string) error {
	switch k.Provider {
	case "local":
		if k.LocalRingDir == "" || k.AWSKMS != nil {
			return fmt.Errorf("%s.local_ring_dir is required with provider local", name)
		}
	case "aws-kms":
		a := k.AWSKMS
		if a == nil || a.KeyARN == "" || a.Region == "" || k.LocalRingDir != "" {
			return fmt.Errorf("%s.aws_kms needs key_arn and region", name)
		}
	default:
		return fmt.Errorf("%s.provider must be local or aws-kms (there is no plaintext or implicit fallback)", name)
	}
	return nil
}

func (a *ArchiveConfig) validate() error {
	switch a.Adapter {
	case "local":
		if a.Local == nil || a.Local.Dir == "" || a.S3 != nil {
			return errors.New("archive.local.dir is required with adapter local")
		}
	case "s3":
		s := a.S3
		if s == nil || a.Local != nil || s.Bucket == "" || s.Region == "" || s.Prefix == "" || !strings.HasSuffix(s.Prefix, "/") {
			return errors.New("archive.s3 needs bucket, region and a prefix ending in /")
		}
	default:
		return errors.New("archive.adapter must be local or s3")
	}
	if err := a.Keys.validate("archive.keys"); err != nil {
		return err
	}
	if p := a.PreservationKeys; p != nil {
		if err := p.validate("archive.preservation_keys"); err != nil {
			return err
		}
		// Preserved copies must not depend on, or keep, the routine key.
		if p.Provider == a.Keys.Provider && (p.Provider == "local" && filepath.Clean(p.LocalRingDir) == filepath.Clean(a.Keys.LocalRingDir) ||
			p.Provider == "aws-kms" && p.AWSKMS.KeyARN == a.Keys.AWSKMS.KeyARN) {
			return errors.New("archive.preservation_keys must be a different key from archive.keys")
		}
	}
	// Zero takes the default (docs/e03-custody-contract.md section 14.1).
	for _, b := range []struct {
		name      string
		v, lo, hi int64
	}{
		{"segment_max_bytes", a.SegmentMaxBytes, 1 << 20, 1 << 30},
		{"segment_max_records", int64(a.SegmentMaxRecords), 1, 65536},
		{"segment_max_age_s", int64(a.SegmentMaxAgeSeconds), 1, 3600},
		{"multipart_threshold", a.MultipartThreshold, 5 << 20, 5 << 30},
		{"overdue_after_s", int64(a.OverdueAfterSeconds), 60, 604800},
		{"evict_local_after_s", int64(a.EvictLocalAfterSeconds), 1, 31536000},
		{"lost_recheck_s", int64(a.LostRecheckSeconds), 1, 604800},
	} {
		if b.v != 0 && (b.v < b.lo || b.v > b.hi) {
			return fmt.Errorf("archive.%s must be between %d and %d", b.name, b.lo, b.hi)
		}
	}
	return nil
}

// keyProvider opens a configured key provider (with its preflight).
func (c *Config) keyProvider(ctx context.Context, k ArchiveKeysConfig) (keys.Provider, error) {
	switch k.Provider {
	case "local":
		return keys.OpenLocal(c.Path(k.LocalRingDir))
	case "aws-kms":
		a := k.AWSKMS
		awsCfg, err := awsconf.Load(ctx, c.awsSettings(a.Region, a.Endpoint, a.Credentials), nil)
		if err != nil {
			return nil, err
		}
		prov, err := awskms.New(awsCfg, a.KeyARN, a.Endpoint)
		if err != nil {
			return nil, err
		}
		if err := prov.Preflight(ctx); err != nil {
			return nil, fmt.Errorf("key preflight: %w", err)
		}
		return prov, nil
	}
	return nil, fmt.Errorf("unknown key provider %q", k.Provider)
}

func (c *Config) awsSettings(region, endpoint string, cred AWSCredentials) awsconf.Settings {
	return awsconf.Settings{Region: region, Endpoint: endpoint, CredentialsFrom: cred.Source, CredentialsFile: c.Path(cred.File), RoleARN: cred.RoleARN}
}

// ArchiveRuntime is the platform's archive: the archiver and the role
// stores and key provider it uses.
type ArchiveRuntime struct {
	Archiver *archive.Archiver
	Writer   objstore.Store
	Reader   objstore.Store
	Deleter  objstore.Store
	Keys     keys.Provider
	Cache    *keys.Cache
	// Preservation is the preservation key provider (nil: none).
	Preservation keys.Provider
	Kind         string
	Preflight    objstore.BucketReport
}

// archiveStores opens the archive's role stores and checks the bucket
// (preflight): an incompatible bucket is refused before anything is
// written.
func archiveStores(ctx context.Context, cfg *Config) (*ArchiveRuntime, error) {
	a := cfg.Archive
	rt := &ArchiveRuntime{Kind: a.Adapter}
	switch a.Adapter {
	case "local":
		dir := cfg.Path(a.Local.Dir)
		for _, x := range []struct {
			role objstore.Role
			dst  *objstore.Store
		}{{objstore.RoleWriter, &rt.Writer}, {objstore.RoleReader, &rt.Reader}, {objstore.RoleDeleter, &rt.Deleter}} {
			s, err := objstore.OpenLocal(dir, cfg.Installation, x.role)
			if err != nil {
				return nil, err
			}
			*x.dst = s
		}
	case "s3":
		s := a.S3
		mk := func(cred AWSCredentials) (objstore.Store, error) {
			awsCfg, err := awsconf.Load(ctx, cfg.awsSettings(s.Region, s.Endpoint, cred), nil)
			if err != nil {
				return nil, err
			}
			return objstore.NewS3(awsCfg, s.Bucket, s.Prefix, s.Endpoint), nil
		}
		var err error
		if rt.Writer, err = mk(s.Writer); err != nil {
			return nil, err
		}
		if rt.Reader, err = mk(s.Reader); err != nil {
			return nil, err
		}
		if s.Deleter != nil {
			if rt.Deleter, err = mk(*s.Deleter); err != nil {
				return nil, err
			}
		}
	}
	rep, err := rt.Writer.Preflight(ctx)
	if err != nil {
		return nil, fmt.Errorf("archive preflight: %w", err)
	}
	prefix := ""
	if a.S3 != nil {
		prefix = a.S3.Prefix
	}
	if problems := archive.CheckBucket(rep, prefix); len(problems) > 0 {
		return nil, fmt.Errorf("archive bucket is incompatible (nothing was written): %s", strings.Join(problems, "; "))
	}
	rt.Preflight = rep
	return rt, nil
}

// openArchive builds the archive from cfg (nil when not configured). It
// refuses an incompatible bucket (preflight) before anything is written.
func (p *Platform) openArchive(cfg *Config, logger *slog.Logger) (*ArchiveRuntime, error) {
	a := cfg.Archive
	if a == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	rt, err := archiveStores(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if rt.Keys, err = cfg.keyProvider(ctx, a.Keys); err != nil {
		return nil, err
	}
	if a.PreservationKeys != nil {
		if rt.Preservation, err = cfg.keyProvider(ctx, *a.PreservationKeys); err != nil {
			return nil, fmt.Errorf("preservation keys: %w", err)
		}
	}
	var trace func(archive.SegmentTrace)
	if a.Trace {
		counts := &objstore.Counts{}
		rt.Writer, rt.Reader = objstore.Counted{Store: rt.Writer, C: counts}, objstore.Counted{Store: rt.Reader, C: counts}
		if rt.Deleter != nil {
			rt.Deleter = objstore.Counted{Store: rt.Deleter, C: counts}
		}
		ck := &keys.Counted{Provider: rt.Keys}
		rt.Keys = ck
		if trace, err = archiveTracer(filepath.Join(cfg.Path(cfg.StateDir), "archive-trace.jsonl"), counts, ck); err != nil {
			return nil, err
		}
	}
	entries, ttl := 256, 300
	if a.Keys.CacheEntries != nil {
		entries = *a.Keys.CacheEntries
	}
	if a.Keys.CacheTTLSeconds != nil {
		ttl = *a.Keys.CacheTTLSeconds
	}
	rt.Cache = keys.NewCache(rt.Keys, entries, time.Duration(ttl)*time.Second)
	acfg := archive.Config{IndexedWork: a.ExperimentalIndexedWork, Class: a.Class, SegmentMaxBytes: a.SegmentMaxBytes, SegmentMaxRecords: a.SegmentMaxRecords, SegmentMaxAge: time.Duration(a.SegmentMaxAgeSeconds) * time.Second,
		MultipartThreshold: a.MultipartThreshold, OverdueAfter: time.Duration(a.OverdueAfterSeconds) * time.Second, StagingDir: filepath.Join(cfg.Path(cfg.StateDir), "archive-staging"),
		EvictLocalAfter: time.Duration(a.EvictLocalAfterSeconds) * time.Second, LostRecheck: time.Duration(a.LostRecheckSeconds) * time.Second, Trace: trace}
	if cfg.CustodyRuntime == GroupedCustodyV1 {
		acfg.SegmentMaxRecords = 256
	}
	rt.Archiver, err = archive.New(p.Store, acfg, rt.Writer, rt.Reader, rt.Cache, logger)
	if err != nil {
		return nil, err
	}
	return rt, nil
}

// archiveTracer appends one JSON line per committed segment.
func archiveTracer(path string, counts *objstore.Counts, ck *keys.Counted) (func(archive.SegmentTrace), error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	return func(t archive.SegmentTrace) {
		line, _ := json.Marshal(struct {
			archive.SegmentTrace
			ObjectOps objstore.CountsSnapshot `json:"object_ops"`
			KeyOps    map[string]int64        `json:"key_ops"`
		}{t, counts.Snapshot(), map[string]int64{"generate": ck.Generates.Load(), "unwrap": ck.Unwraps.Load()}})
		mu.Lock()
		f.Write(append(line, '\n'))
		mu.Unlock()
	}, nil
}
