package platform

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/api"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/assessments"
	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/ingest"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/preserve"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/sensors"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/verify"
	"github.com/drost-ai/sentry/internal/version"
	"github.com/drost-ai/sentry/internal/work"
)

// Platform is an assembled platform instance.
type Platform struct {
	// SensorCatalogLimit is the bbolt catalog's development limit for
	// sensor evidence, set at Open from the configuration or the process's
	// memory budget (0: no limit, the PostgreSQL production profile), and
	// SensorCatalogBasis what it was derived from.
	SensorCatalogLimit int64
	SensorCatalogBasis string

	Config   *Config
	Store    *store.Store
	Auth     *auth.Service
	API      *api.Server
	Ingest   *ingest.Service
	Sensors  *ingest.SensorService
	Detector *detect.Detector
	Actions  *action.Service
	Verifier *verify.Verifier
	Archive  *ArchiveRuntime
	// Retention administers retention policies and holds (E03).
	Retention *retention.Service
	Metadata  *retention.Metadata
	// Layout runs the record layout migration (KS-19 Q-01 R1).
	Layout *store.LayoutWorker
	// Preservation runs preservation jobs (nil without preservation keys).
	Preservation *preserve.Service
	Log          *slog.Logger

	background  []func(ctx context.Context)
	extraHealth func(targets []string, all bool) []contract.ComponentHealth
	// WrapHandler, when set, wraps the API handler (tests use it to check
	// every live response against the published contract).
	WrapHandler func(http.Handler) http.Handler
}

// Open assembles the platform from cfg: it opens the catalog, bootstraps the
// admin principal from the out-of-band token digest and builds the API.
func Open(cfg *Config, logger *slog.Logger) (*Platform, error) {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	st, err := OpenStore(cfg, logger)
	if err != nil {
		return nil, err
	}
	rep := st.Recovery()
	logger.Info("catalog opened", "installation", cfg.Installation, "catalog", st.Catalog(), "records", rep.Records, "journal_head", rep.JournalHead, "removed_temp_files", rep.RemovedTempFiles, "removed_orphan_blobs", rep.RemovedOrphanBlobs, "pending_staged_blobs", rep.PendingStaged)
	a := auth.New(st)
	digest, err := readDigest(cfg.Path(cfg.AdminTokenDigestFile))
	if err != nil {
		st.Close()
		return nil, err
	}
	if _, err := a.BootstrapAdmin(digest, false); err != nil {
		st.Close()
		return nil, err
	}
	p := &Platform{Config: cfg, Store: st, Auth: a, Log: logger}
	var activationKey []byte
	if cfg.EmergencyKeyFile != "" {
		k, err := seal.LoadKeyFile(cfg.Path(cfg.EmergencyKeyFile))
		if err != nil {
			st.Close()
			return nil, err
		}
		activationKey = k.Subkey(seal.PurposeActivation)
	}
	frontDoors := map[string]*api.FrontDoorTrust{}
	for _, fd := range cfg.FrontDoors {
		key, err := emergency.LoadPublicKey(cfg.Path(fd.ReceiptKeyFile))
		if err == nil {
			frontDoors[fd.Target], err = api.NewFrontDoorTrust(fd.Installation, key)
		}
		if err != nil {
			st.Close()
			return nil, fmt.Errorf("front door of target %s: %w", fd.Target, err)
		}
	}
	p.API = api.New(api.Options{Store: st, Auth: a, Logger: logger, AdminAllowNonLoopback: cfg.AdminAllowNonLoopback, Build: version.Get("sentry-platform").String(), ActivationKey: activationKey, Custody: archive.CustodyView{}, Preserved: preserve.IsPreserved, FrontDoors: frontDoors})
	p.Ingest = ingest.New(st, logger)
	st.AddPrefetcher(func(tx *store.Tx, ids []string) { features.PrefetchHandleOwners(tx, ids, false) })
	features.RegisterGroupHooks(st)
	p.Ingest.AddPreparedExtenderWithInline(features.Extender, func(st *store.Store, recs []*contract.ProducerRecord) []ingest.Extender {
		prepared := features.PrepareBatch(st, recs)
		out := make([]ingest.Extender, len(prepared))
		for i, fn := range prepared {
			out[i] = fn
		}
		return out
	}, func(st *store.Store, recs []*contract.ProducerRecord, inputs []store.InlineBlob) []ingest.Extender {
		prepared := features.PrepareBatchInline(st, recs, inputs)
		out := make([]ingest.Extender, len(prepared))
		for i, fn := range prepared {
			out[i] = fn
		}
		return out
	})
	// A record arriving behind retention's planning cursor joins its
	// deferred set.
	p.Ingest.AddExtender(retention.Extend)
	st.AddTargetPrefetcher(retention.Prefetch)
	if p.Archive, err = p.openArchive(cfg, logger); err != nil {
		st.Close()
		return nil, err
	}
	if p.Archive != nil {
		ar := p.Archive.Archiver
		archive.RegisterHealthCensus(st)
		if _, err := archive.PrepareHealthCensus(context.Background(), st); err != nil {
			logger.Warn("archive segment health counts could not initialize", "error", err)
		}
		p.AddBackground(func(ctx context.Context) { archive.RunHealthCensus(ctx, st, logger) })
		p.Ingest.AddExtender(ar.Extend)
		if n, err := archive.IndexPending(st); err != nil {
			st.Close()
			return nil, err
		} else if n > 0 {
			logger.Info("archive pending index built", "records", n)
		}
		if n, err := ar.Recover(); err != nil {
			st.Close()
			return nil, err
		} else if n > 0 {
			logger.Info("archive segments resumed", "segments", n)
		}
		p.AddBackground(ar.Run)
		for _, r := range ar.Runners() {
			p.AddBackground(r.Run)
		}
		st.SetColdReader(archive.NewCold(st, p.Archive.Reader, p.Archive.Cache))
		p.AddBackground(func(ctx context.Context) {
			t := time.NewTicker(10 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if n, err := ar.CleanupUploads(ctx); err != nil {
						logger.Warn("archive upload cleanup failed", "error", err.Error())
					} else if n > 0 {
						logger.Info("archive orphan uploads aborted", "uploads", n)
					}
				}
			}
		})
	}
	p.Ingest.Register(p.API)
	// Sensor records (E05) share custody: archive queueing, retention
	// lateness and coverage run in each record's commit transaction.
	p.Sensors = ingest.NewSensor(st, logger)
	if st.Catalog().Kind == "bbolt" {
		p.SensorCatalogLimit, p.SensorCatalogBasis = cfg.SensorCatalogLimitBytes, "configured (sensor_catalog_limit_bytes)"
		if p.SensorCatalogLimit == 0 {
			p.SensorCatalogLimit, p.SensorCatalogBasis = defaultSensorCatalogLimit()
		}
		logger.Info("bbolt catalog: sensor evidence limit", "limit", gib(p.SensorCatalogLimit), "basis", p.SensorCatalogBasis)
		p.Sensors.Admit = p.admitSensorBatch
	}
	p.Sensors.AddHook(retention.ExtendSensor)
	if p.Archive != nil {
		p.Sensors.AddHook(p.Archive.Archiver.ExtendSensor)
	}
	p.Sensors.AddHook(sensors.Hook)
	p.Sensors.Register(p.API)
	p.API.RegisterSensor()
	p.Detector = detect.New(st, logger)
	p.Detector.SetProtectionHorizon(cfg.IncidentProtection())
	p.AddBackground(p.Detector.Run)
	p.API.RegisterEvidence(p.Detector)
	p.Actions = action.New(st, logger)
	// Catalogs written by earlier builds are converted once, before anything
	// reads them; a catalog that cannot be converted is refused unchanged.
	upgrade, err := p.Actions.UpgradeCatalog()
	if err != nil {
		st.Close()
		return nil, err
	}
	if upgrade.Ran {
		logger.Info("catalog upgraded", "upgrade", upgrade)
	}
	if err := features.InitializeHandleActions(st, p.Actions.IndexActiveHandleOwners); err != nil {
		st.Close()
		return nil, err
	}
	p.AddBackground(func(ctx context.Context) {
		features.RunHandleLifecycle(ctx, st, func(err error) { p.Log.Warn("match handle lifecycle deferred", "error", err.Error()) })
	})
	p.API.RegisterActions(p.Actions)
	p.AddBackground(func(ctx context.Context) { p.Actions.RunExpiry(ctx, time.Second) })
	p.AddBackground(p.Actions.RevalidationRunner().Run)
	var retArchive *retention.Archive
	if p.Archive != nil {
		retArchive = &retention.Archive{Writer: p.Archive.Writer, Deleter: p.Archive.Deleter}
		if cfg.Archive.S3 != nil {
			retArchive.Bucket, retArchive.Prefix = cfg.Archive.S3.Bucket, cfg.Archive.S3.Prefix
		}
	}
	p.Retention = retention.New(st, retArchive, logger)
	p.AddBackground(p.Retention.Runner().Run)
	p.AddBackground(p.Retention.RunGroups)
	st.AddGroupRawRetired(func(tx *store.Tx, g *store.EvidenceGroup) error {
		for id := range g.Segments {
			if err := work.Enqueue(tx, retention.Queue, work.LaneBulk, "s:"+id, st.Now(), nil); err != nil {
				return err
			}
		}
		return nil
	})
	sharedStatus, err := st.SharedPayloadStatus()
	if err != nil {
		st.Close()
		return nil, err
	}
	if sharedStatus.Admission || sharedStatus.FilesPublished > 0 {
		p.AddBackground(p.Retention.SharedFileRunner().Run)
	}
	p.Layout = store.DefaultLayoutWorker()
	p.AddBackground(func(ctx context.Context) {
		p.Layout.Run(ctx, st, func(msg string, args ...any) { p.Log.Warn(msg, args...) })
	})
	p.API.RegisterRetention(p.Retention)
	metadataConfig := retention.MetadataConfig{}
	if cfg.Metadata != nil {
		metadataConfig = *cfg.Metadata
	}
	p.Metadata, err = retention.NewMetadata(st, metadataConfig, []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, logger)
	if err != nil {
		st.Close()
		return nil, err
	}
	p.AddBackground(p.Metadata.Run)
	p.API.RegisterMetadata(p.Metadata)

	p.API.RegisterBackup(func() (contract.BackupManifest, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		return p.Backup(ctx)
	})
	if p.Archive != nil && p.Archive.Preservation != nil {
		pkeys := keys.NewCache(p.Archive.Preservation, 64, 5*time.Minute)
		st.SetPreservedReader(preserve.NewReader(st, p.Archive.Reader, pkeys))
		if p.Preservation, err = preserve.New(st, p.Archive.Writer, p.Archive.Reader, pkeys, filepath.Join(cfg.Path(cfg.StateDir), "preservation-staging"), logger); err != nil {
			st.Close()
			return nil, err
		}
		p.AddBackground(p.Preservation.Runner().Run)
		p.API.RegisterPreservation(p.Preservation)
	} else {
		p.API.RegisterPreservation(nil)
	}
	var verifier api.Verifier
	if cfg.ProbeKeyFile != "" {
		probeKey, err := seal.LoadKeyFile(cfg.Path(cfg.ProbeKeyFile))
		if err != nil {
			st.Close()
			return nil, err
		}
		probeClient, err := ProbeHTTPClient(cfg)
		if err != nil {
			st.Close()
			return nil, err
		}
		p.Verifier = verify.New(st, p.Actions, probeKey, probeClient, logger)
		p.AddBackground(p.Verifier.Run)
		verifier = p.Verifier
	}
	p.API.RegisterExecutor(p.Actions, verifier)
	p.AddBackground(func(ctx context.Context) {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				p.Actions.MarkUnacknowledged()
			}
		}
	})
	// Staging files and unreferenced blob files left by failed uploads are
	// collected while running, never under an upload or a reader
	// (docs/e03-custody-contract.md section 7).
	p.AddBackground(func(ctx context.Context) {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if rep, err := p.Store.CollectOrphans(time.Hour); err != nil {
					logger.Warn("blob collection failed", "error", err.Error())
				} else if rep.RemovedOrphans+rep.RemovedStaging > 0 {
					logger.Info("blob collection", "report", rep)
				}
			}
		}
	})
	p.extraHealth = p.executorHealth
	p.API.SetHealthSource(p.health)
	// Activate after recovery and assembly, at the same before-serving boundary
	// as the qualified runtime. Recovery keeps its existing transaction path.
	if cfg.groupedCustodyRuntime() {
		if err := st.EnableGroupKeyRouting(); err != nil {
			st.Close()
			return nil, err
		}
		p.Ingest.EnableInlineCommitExperiment()
		p.Archive.Archiver.EnablePlacementHintsExperiment()
		p.Archive.Archiver.EnableGroupSummariesExperiment()
		if cfg.CustodyRuntime == GroupedCustodyV2 || cfg.CustodyRuntime == GroupedCustodyV3 || cfg.CustodyRuntime == SealedCustodyV1 {
			p.Archive.Archiver.EnableNativeFramePublicationExperiment()
		}
		if cfg.CustodyRuntime == GroupedCustodyV3 {
			st.EnableMultiGroupPrefetchExperiment()
		}
	}
	return p, nil
}

func readDigest(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("admin token digest: %w", err)
	}
	digest := strings.TrimSpace(string(data))
	if len(digest) != 64 {
		return "", errors.New("admin token digest file must contain 64 hex characters")
	}
	return digest, nil
}

// gapDegradedFor is how long health stays degraded after a protected
// consumer skipped journal events; the gap stays listed after that.
const gapDegradedFor = 24 * time.Hour

// journalGroupOverdueAfter is how long a journal group may stay past its
// retirement due time before health calls the history over its age limit.
// Retirement runs every 100 ms; this only keeps a group that is being retired
// in the next few passes from flapping the status.
const journalGroupOverdueAfter = 30 * time.Second

// journalHealth reports the journal's extent, the pruning held back past
// its count horizon and each protected consumer's position and last gap.
func journalHealth(js store.JournalState, now time.Time) contract.ComponentHealth {
	h := contract.ComponentHealth{Component: "journal", Status: "ok", LastSeen: &now}
	horizon := "no event-count limit"
	if js.Retention > 0 {
		horizon = fmt.Sprintf("keeps %d events", js.Retention)
	}
	detail := fmt.Sprintf("head %d, floor %d (%s)", js.Head, js.Floor, horizon)
	if js.AccountingEnabled {
		detail += fmt.Sprintf("; %d journal value bytes, age limit %ds, byte limit %d", js.ValueBytes, js.RetainSeconds, js.RetainBytes)
		if !js.AccountingComplete {
			h.Status = "degraded"
			detail += "; accounting migration in progress"
		}
		overAge := js.RetainSeconds > 0 && js.OldestRetainedAt != nil && js.OldestRetainedAt.Before(now.Add(-time.Duration(js.RetainSeconds)*time.Second))
		if js.GroupedAgeDueAt != nil {
			// Grouped history is retired a whole journal group at a time, so
			// its oldest event normally outlives the age limit by up to the
			// group's span. It exceeds the limit only when the group itself
			// stays past its due time.
			overAge = now.After(js.GroupedAgeDueAt.Add(journalGroupOverdueAfter))
			detail += fmt.Sprintf("; grouped history retires by whole group %ds after the group seals", js.GroupedAgeLimitSeconds)
		}
		if js.AccountingComplete && ((js.RetainBytes > 0 && js.ValueBytes > uint64(js.RetainBytes)) || overAge) {
			h.Status = "degraded"
			detail += "; history exceeds limits; inspect maintenance capacity and consumer lag"
		}
		if js.RecentAdmissionRefusal {
			h.Status = "degraded"
			detail += fmt.Sprintf("; recent journal refusal (%d event bytes, producer budget %d)", js.RefusedEventBytes, js.ProducerBudgetBytes)
		}
		if js.AdmissionPaused {
			h.Status = "degraded"
			detail += "; producer admission paused: recover the protected consumer or review capacity/horizons"
		}
		if js.ProtectedOverage > 0 {
			h.Status = "degraded"
			detail += fmt.Sprintf("; %d protected journal bytes above the admission cap", js.ProtectedOverage)
		}
	}

	if js.HeldBack > 0 {
		detail += fmt.Sprintf(", pruning %d events behind", js.HeldBack)
		if js.HeldBack > js.Retention {
			h.Status = "degraded"
		}
	}
	for _, c := range js.Consumers {
		detail += fmt.Sprintf("; %s at %d", c.Name, c.Checkpoint)
		if js.LagDegradedAfter > 0 && c.LagAge > js.LagDegradedAfter {
			h.Status = "degraded"
			detail += fmt.Sprintf(" (lag %s)", c.LagAge.Round(time.Second))
		}
		if g := c.LastGap; g != nil {
			detail += fmt.Sprintf(", skipped %d-%d at %s", g.From+1, g.To, g.RecordedAt.UTC().Format(time.RFC3339))
			if g.Reason != "" {
				detail += " (" + g.Reason + ")"
			}
			period := js.GapAlertFor
			if period == 0 {
				period = gapDegradedFor
			}
			if now.Sub(g.RecordedAt) < period {
				h.Status = "degraded"
			}
		}
	}
	h.Detail = truncate(detail, 256)
	return h
}

// health reports detector backlog, producer delivery recency and the absent
// archive. A producer that has not committed recently is "unknown" (it may
// simply have no traffic), never "ok" by assumption.
func (p *Platform) health(targets []string, all bool) []contract.ComponentHealth {
	now := p.Store.Now()
	out := []contract.ComponentHealth{}
	lag := p.Detector.Lag()
	det := contract.ComponentHealth{Component: "detector", Status: "ok", LastSeen: &now, Detail: fmt.Sprintf("%d journal events not yet processed", lag)}
	if lag > 1000 {
		det.Status = "degraded"
	}
	// A full protected-evidence budget does not stop detection: incidents
	// are recorded and state that the citation is unprotected. Report it
	// until an operator frees or raises the budget.
	var prot store.GroupProtectionStatus
	var grouped bool
	p.Store.View(func(tx *store.Tx) error { prot, grouped, _ = tx.GroupProtectionUsage(); return nil })
	if grouped {
		refused, at := p.Detector.ProtectionRefusals()
		det.ProtectionBudget = &prot
		det.Detail += fmt.Sprintf("; protected %d/%d records, %d bytes reserved including %d growth, admission budget %d bytes",
			prot.Records, prot.MaxRecords, prot.ReservedBytes, prot.GrownBytes, prot.MaxBytes)
		if refused > 0 {
			det.Status = "degraded"
			det.Detail += fmt.Sprintf("; %s: %d cited records left unprotected since start, last %s", store.ReasonProtectionCapacity, refused, at.UTC().Format(time.RFC3339))
		} else if prot.Records >= prot.MaxRecords || prot.MaxBytes-prot.ReservedBytes < 128<<10 {
			det.Status = "degraded"
			det.Detail += "; " + store.ReasonProtectionCapacity + ": budget is full, new incident citations will be unprotected"
		}
		if p.Config.IncidentProtection() == 0 {
			det.Detail += "; incident claims never expire (incident_protection_seconds is not set)"
		}
		det.Detail = truncate(det.Detail, 256)
	}
	out = append(out, det)
	if js, err := p.Store.JournalState(); err == nil {
		out = append(out, journalHealth(js, now))
	} else {
		out = append(out, contract.ComponentHealth{Component: "journal", Status: "degraded", Detail: "journal state could not be read"})
	}
	if p.Archive == nil {
		out = append(out, contract.ComponentHealth{Component: "archive", Status: "unavailable", Detail: "no archive in this profile; evidence is local_only"})
	} else {
		var as archive.Stats
		archiveErr := p.Store.View(func(tx *store.Tx) error {
			var err error
			as, err = archive.HealthOverview(tx, now, 100000)
			return err
		})
		c := contract.ComponentHealth{Component: "archive", Status: "degraded", Detail: "archive state could not be read"}
		if errors.Is(archiveErr, store.ErrArchiveSegmentCensusUnavailable) {
			c.Detail = "archive segment counts unavailable"
		}
		if archiveErr == nil {
			c.Status, c.LastSeen = "ok", &now
			c.Detail = truncate(fmt.Sprintf("%s adapter: %d records pending (oldest %s), %d active, %d committed, %d conflict segments", p.Archive.Kind, as.Pending, as.OldestPending.Round(time.Second), as.Active, as.Committed, as.Conflicts), 256)
			c.Detail = truncate(c.Detail+"; scheduler "+p.Archive.Archiver.SchedulerMode(), 256)
			if as.OldestPending > p.Archive.Archiver.Config().OverdueAfter || as.Conflicts > 0 {
				c.Status = "degraded"
			}
		}
		out = append(out, c)
	}
	cat := p.Store.Catalog()
	cc := contract.ComponentHealth{Component: "catalog", Status: "ok", LastSeen: &now, Detail: truncate(fmt.Sprintf("%s %s (%s)", cat.Kind, cat.Version, cat.Isolation), 256)}
	if size, ok, _ := p.Store.CatalogSize(context.Background()); ok {
		cc.Detail = truncate(fmt.Sprintf("%s %s (%s): %s live of %s on disk, %d commits", cat.Kind, cat.Version, cat.Isolation, gib(size.InUse), gib(size.Bytes), p.Store.Commits()), 256)
		if p.SensorCatalogLimit > 0 {
			cc.Detail = truncate(cc.Detail+fmt.Sprintf("; development profile, sensor evidence limit %s (%s)", gib(p.SensorCatalogLimit), p.SensorCatalogBasis), 256)
			if size.InUse > p.SensorCatalogLimit {
				cc.Status = "degraded"
			}
		}
	}
	out = append(out, cc)
	if shared, err := p.Store.SharedPayloadStatus(); err != nil {
		out = append(out, contract.ComponentHealth{Component: "shared_payloads", Status: "degraded", LastSeen: &now, Detail: "shared storage state could not be read"})
	} else if shared.Admission || shared.FilesPublished > 0 {
		state := "ok"
		out = append(out, contract.ComponentHealth{Component: "shared_payloads", Status: state, LastSeen: &now, Detail: truncate(fmt.Sprintf("experimental admission %t; %d of %d files collected, %d deleting; %d of %d ciphertext bytes unlinked; %d members relocated; logical expiry is separate", shared.Admission, shared.FilesCollected, shared.FilesPublished, shared.FilesDeleting, shared.CipherBytesUnlinked, shared.CipherBytesPublished, shared.MembersRelocated), 256)})
	}
	if ls, err := p.Store.LayoutStatus(); err != nil {
		out = append(out, contract.ComponentHealth{Component: "catalog_layout", Status: "degraded", LastSeen: &now, Detail: truncate(err.Error(), 256)})
	} else if ws := p.layoutState(); ws.Failures > 0 {
		out = append(out, contract.ComponentHealth{Component: "catalog_layout", Status: "degraded", LastSeen: &now,
			Detail: truncate(fmt.Sprintf("migration step failing since %s (%d in a row), retrying: %s", ws.FailingFrom.UTC().Format(time.RFC3339), ws.Failures, ws.LastError), 256)})
	} else if ls.Complete {
		out = append(out, contract.ComponentHealth{Component: "catalog_layout", Status: "ok", LastSeen: &now,
			Detail: truncate(fmt.Sprintf("every record's sealed envelope is apart from its row (%d moved by the migration, completed %s)", ls.Moved, ls.CompletedAt.UTC().Format(time.RFC3339)), 256)})
	} else {
		out = append(out, contract.ComponentHealth{Component: "catalog_layout", Status: "ok", LastSeen: &now,
			Detail: truncate(fmt.Sprintf("migrating schema-2 rows: %d envelopes moved, %d rows passed (last step held the writer %s, longest %s; %d envelopes a step); older rows are read as they are",
				ls.Moved, ls.Scanned, p.layoutState().LastHold.Round(time.Millisecond), p.layoutState().MaxHold.Round(time.Millisecond), p.layoutState().Budget.Records), 256)})
	}
	if p.Metadata != nil {
		out = append(out, p.Metadata.Health())
	}
	if p.Retention != nil {
		if grouped := p.Retention.GroupHealth(); grouped != nil {
			out = append(out, *grouped)
		}
		// What retention cost the catalog's single writer (KS-19 Q-01).
		rs := p.Retention.Stats()
		out = append(out, contract.ComponentHealth{Component: "retention", Status: "ok", LastSeen: &now,
			Detail: truncate(fmt.Sprintf("%d records raw-expired, %d derived-expired; %d intent rows, %d keys in %d transactions holding the writer %s (longest %s), %d records per transaction now; catalog writer %s in total",
				rs.RawExpired, rs.DerivedExpired, rs.IntentRows, rs.Writes, rs.Transactions, rs.WriterTime.Round(time.Millisecond), rs.MaxHold.Round(time.Millisecond), rs.Batch,
				p.Store.WriterTime().Round(time.Millisecond)), 256)})
	}
	var queues []work.QueueStats
	p.Store.View(func(tx *store.Tx) error { queues, _ = work.Overview(tx, now, 10000); return nil })
	if len(queues) > 8 {
		queues = queues[:8] // the health document holds at most 32 components
	}
	for _, q := range queues {
		c := contract.ComponentHealth{Component: "work:" + q.Queue, Status: "ok", LastSeen: &now,
			Detail: truncate(fmt.Sprintf("%s lane: %d items, %d due, oldest due %s, max attempts %d", q.Lane, q.Depth, q.Due, q.OldestDue.Round(time.Second), q.MaxRetry), 256)}
		if q.OldestDue > 5*time.Minute {
			c.Status = "degraded"
		}
		out = append(out, c)
	}
	inScope := map[string]bool{}
	for _, t := range targets {
		inScope[t] = true
	}
	epochs, _ := p.Store.AllProducerEpochs()
	for _, e := range epochs {
		if !e.Current || !(all || inScope[e.Target]) {
			continue
		}
		c := contract.ComponentHealth{Component: "producer:" + e.Target + "/" + e.Producer, Status: "unknown", LastSeen: e.LastCommitAt,
			Detail: fmt.Sprintf("epoch ordinal %d, %d records committed", e.Ordinal, e.CommittedCount)}
		if e.LastCommitAt != nil && now.Sub(*e.LastCommitAt) < 5*time.Minute {
			c.Status = "ok"
		}
		out = append(out, c)
	}
	if p.extraHealth != nil {
		out = append(out, p.extraHealth(targets, all)...)
	}
	return out
}

// executorHealth reports each executor's last poll and whether it has
// acknowledged the current desired set.
func (p *Platform) executorHealth(targets []string, all bool) []contract.ComponentHealth {
	now := p.Store.Now()
	inScope := map[string]bool{}
	for _, t := range targets {
		inScope[t] = true
	}
	var out []contract.ComponentHealth
	for _, st := range p.Actions.Executors() {
		if !(all || inScope[st.Target]) {
			continue
		}
		desired := p.Actions.SetRevision(st.Target)
		last := st.LastPoll
		c := contract.ComponentHealth{Component: "executor:" + st.Target, Status: "ok", LastSeen: &last,
			Detail: fmt.Sprintf("acknowledged set %d of %d; gateway clock skew %d ms", st.AckedSet, desired, st.SkewMillis)}
		switch {
		case now.Sub(st.LastPoll) > 60*time.Second:
			c.Status = "degraded"
			c.Detail = "executor has not polled for over 60s; installed controls continue only until their leases end"
		case st.AckedSet < desired:
			c.Status = "degraded"
		}
		out = append(out, c)
	}
	return out
}

// AddBackground registers a goroutine started by Serve.
func (p *Platform) AddBackground(fn func(ctx context.Context)) {
	p.background = append(p.background, func(ctx context.Context) {
		done, err := p.Store.BeginOperation()
		if err != nil {
			return // Close already owns shutdown; do not start another worker.
		}
		defer done()
		fn(ctx)
	})
}

// Close releases the catalog.
func (p *Platform) Close() error { return p.Store.Close() }

// Serve listens until ctx is cancelled, then shuts down gracefully.
func (p *Platform) Serve(ctx context.Context, ln net.Listener) error {
	handler := p.API.Handler()
	if p.WrapHandler != nil {
		handler = p.WrapHandler(handler)
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(p.Log.Handler(), slog.LevelWarn),
	}
	bgCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var bg sync.WaitGroup
	for _, fn := range p.background {
		fn := fn
		bg.Add(1)
		go func() { defer bg.Done(); fn(bgCtx) }()
	}
	// Report a stuck worker after the grace period. Its operation reference
	// still pins the directory: Close cannot release ownership until it exits.
	// Process termination releases the OS lock if a worker cannot be stopped.
	defer func() {
		cancel()
		stopped := make(chan struct{})
		go func() { bg.Wait(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(15 * time.Second):
			p.Log.Error("background work did not stop within 15s of shutdown")
		}
	}()
	errCh := make(chan error, 1)
	go func() {
		if p.Config.TLS != nil {
			errCh <- srv.ServeTLS(ln, p.Config.Path(p.Config.TLS.CertFile), p.Config.Path(p.Config.TLS.KeyFile))
		} else {
			errCh <- srv.Serve(ln)
		}
	}()
	p.Log.Info("platform listening", "addr", ln.Addr().String(), "tls", p.Config.TLS != nil)
	select {
	case <-ctx.Done():
		p.API.BeginShutdown()
		shutdownCtx, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			// A stalled upload must not outlive the directory owner's shutdown.
			// Close interrupts connection-bound body reads after the grace period.
			_ = srv.Close()
			return err
		}
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// RecoverAdmin replaces the admin credential digest. It requires exclusive
// access to the catalog, so the platform must be stopped.
func RecoverAdmin(cfg *Config, digestFile string) error {
	st, err := OpenStore(cfg, nil)
	if err != nil {
		return err
	}
	defer st.Close()
	digest, err := readDigest(digestFile)
	if err != nil {
		return err
	}
	_, err = auth.New(st).BootstrapAdmin(digest, true)
	return err
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ProbeHTTPClient is the HTTP client of the verification prober: nil (the
// verifier's default) unless the configuration names a probe CA, a probe
// client certificate or both. Certificates are always verified.
func ProbeHTTPClient(cfg *Config) (*http.Client, error) {
	if cfg.ProbeCAFile == "" && cfg.ProbeClientCertFile == "" {
		return nil, nil
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.ProbeCAFile != "" {
		data, err := os.ReadFile(cfg.Path(cfg.ProbeCAFile))
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("probe_ca_file: no usable PEM certificates")
		}
		tc.RootCAs = pool
	}
	if cfg.ProbeClientCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.Path(cfg.ProbeClientCertFile), cfg.Path(cfg.ProbeClientKeyFile))
		if err != nil {
			return nil, fmt.Errorf("probe client certificate: %w", err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: tc}}, nil
}

// layoutState is the record layout worker's state (zero before Open
// started it).
func (p *Platform) layoutState() store.LayoutWorkerState {
	if p.Layout == nil {
		return store.LayoutWorkerState{}
	}
	return p.Layout.State()
}
