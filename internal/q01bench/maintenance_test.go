package q01bench

import (
	"time"

	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

// These are closely bracketed observations, not an atomic combination of
// in-memory service counters and a database snapshot. Keep both retention
// samples so a consumer cannot mistake their timing skew for lost metadata.
// No evidence rows are scanned and this observer pins no journal history.
type maintenancePoint struct {
	Resources               *cgroupResources             `json:"cgroup_resources,omitempty"`
	Phase                   string                       `json:"phase"`
	At                      time.Time                    `json:"at"`
	RetentionBefore         retention.Stats              `json:"retention_before"`
	Metadata                retention.MetadataStats      `json:"metadata"`
	RetentionAfter          retention.Stats              `json:"retention_after"`
	Scheduling              retention.MetadataScheduling `json:"scheduling"`
	JournalHead             uint64                       `json:"journal_head"`
	JournalFloor            uint64                       `json:"journal_floor"`
	JournalBytes            uint64                       `json:"journal_value_bytes"`
	JournalObservedAt       time.Time                    `json:"journal_observed_at"`
	JournalOldestRetainedAt *time.Time                   `json:"journal_oldest_retained_at,omitempty"`
	JournalAgeLimitSeconds  int64                        `json:"journal_age_limit_seconds"`
	JournalOldestAge        time.Duration                `json:"journal_oldest_age_ns"`
	JournalAgeOverrun       time.Duration                `json:"journal_age_overrun_ns"`
	JournalConsumers        []store.ConsumerState        `json:"journal_consumers"`
	DatabaseBytes           int64                        `json:"database_bytes"`
	Groups                  map[string]uint64            `json:"group_lifecycle,omitempty"`
	SlotsAllocated          int                          `json:"slots_allocated,omitempty"`
	SlotsRetired            int                          `json:"slots_retired_uncollected,omitempty"`
	SlotsCapacity           int                          `json:"slots_capacity,omitempty"`
	GroupsObservedAt        time.Time                    `json:"groups_observed_at,omitempty"`
	ReadTime                time.Duration                `json:"read_time_ns"`
}

func (b *bench) maintenancePoint() (point maintenancePoint, err error) {
	point.At = time.Now().UTC()
	point.Phase = "measurement"
	point.RetentionBefore = b.env.Platform.Retention.Stats()
	point.Metadata, err = b.env.Platform.Metadata.Stats()
	if err != nil {
		return point, err
	}
	point.RetentionAfter = b.env.Platform.Retention.Stats()
	point.Scheduling = b.env.Platform.Metadata.Scheduling()
	if b.cfg.GroupRetention {
		point.Groups = b.groupLifecycle()
		err = b.env.Store().View(func(tx *store.Tx) error {
			var e error
			point.SlotsAllocated, point.SlotsRetired, point.SlotsCapacity, e = tx.GroupStorageUsage()
			return e
		})
		if err != nil {
			return point, err
		}
		point.GroupsObservedAt = time.Now().UTC()
	}
	journal, err := b.env.Store().JournalState()
	if err != nil {
		return point, err
	}
	point.JournalHead, point.JournalFloor, point.JournalBytes = journal.Head, journal.Floor, journal.ValueBytes
	// Use a timestamp after the read: age is a conservative observation bound,
	// not an atomic wall-clock/database snapshot. Keep the original timestamp.
	point.JournalObservedAt = time.Now().UTC()
	point.JournalOldestRetainedAt = journal.OldestRetainedAt
	point.JournalAgeLimitSeconds = journal.RetainSeconds
	point.JournalConsumers = journal.Consumers
	if journal.OldestRetainedAt != nil {
		point.JournalOldestAge = max(time.Duration(0), point.JournalObservedAt.Sub(*journal.OldestRetainedAt))
		if journal.RetainSeconds > 0 {
			point.JournalAgeOverrun = max(time.Duration(0), point.JournalOldestAge-time.Duration(journal.RetainSeconds)*time.Second)
		}
	}
	point.DatabaseBytes, err = b.dbSize()
	if err == nil && b.cfg.CgroupDiagnostics {
		var resources cgroupResources
		resources, err = readCgroupResources("/sys/fs/cgroup")
		if err == nil {
			resources.AccountingEvents = b.recordLog.len()
			point.Resources = &resources
		}
	}
	point.ReadTime = time.Since(point.At)
	return
}
