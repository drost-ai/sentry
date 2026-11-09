// Package groupconfig defines grouped evidence retention settings without linking catalog code.
package groupconfig

import (
	"errors"
	"regexp"
	"time"
)

// Config is an explicit new-admission contract. Source clocks remain
// unchanged; these periods start when immutable admission membership is sealed.
// Increasing policy periods applies to already sealed groups as well.
type Config struct {
	CustodyOverdueNanos int64  `json:"custody_overdue_ns,omitempty"`
	CustodyMode         string `json:"custody_mode,omitempty"`
	ArchiveClass        string `json:"archive_class,omitempty"`
	ArchiveMaxRecords   int    `json:"archive_max_records,omitempty"`
	JournalSeconds      int64  `json:"journal_seconds"`
	HistorySeconds      int64  `json:"history_seconds"`
	BucketSeconds       int64  `json:"bucket_seconds"`
	RawSeconds          int64  `json:"raw_seconds"`
	DerivedSeconds      int64  `json:"derived_seconds"`
	Slots               int    `json:"slots"`
	MaxRecords          int    `json:"max_records"`
	MaxSources          int    `json:"max_sources"`
	MaxProtectedRecords int    `json:"max_protected_records"`
	MaxProtectedBytes   int64  `json:"max_protected_bytes"`
}

var archiveClassName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func (c Config) CustodyOverdueAfter() time.Duration {
	if c.CustodyMode == "" {
		return 0
	}
	if c.CustodyOverdueNanos > 0 {
		return time.Duration(c.CustodyOverdueNanos)
	}
	return 10 * time.Minute
}
func (c Config) Validate() error {
	if c.CustodyOverdueNanos < 0 || c.CustodyOverdueNanos > int64(365*24*time.Hour) {
		return errors.New("custody overdue bound must be finite and nonnegative")
	}

	if c.CustodyMode != "" && c.CustodyMode != "sealed-v1" {
		return errors.New("unknown native custody mode")
	}
	if c.CustodyMode == "" && c.ArchiveClass != "" || c.CustodyMode != "" && !archiveClassName.MatchString(c.ArchiveClass) {
		return errors.New("sealed native custody requires an immutable archive class")
	}
	if c.MaxProtectedRecords > 100000 {
		return errors.New("group protection record budget exceeds 100000")
	}
	if c.ArchiveMaxRecords < 0 || c.ArchiveMaxRecords > 4096 || c.JournalSeconds < 1 || c.JournalSeconds > 365*86400 || c.HistorySeconds < 1 || c.HistorySeconds > 365*86400 || c.BucketSeconds < 1 || c.BucketSeconds > 3600 || c.RawSeconds < 1 || c.DerivedSeconds < c.RawSeconds || c.DerivedSeconds > 365*86400 || c.Slots < 16 || c.Slots > 4096 || c.MaxRecords < 1 || c.MaxRecords > 100000 || c.MaxSources < 1 || c.MaxSources > 256 || c.MaxProtectedRecords < 1 || c.MaxProtectedBytes < 1 {
		return errors.New("group retention requires finite ordered periods, bounded slots/membership/sources and protected budgets")
	}
	// Each target/kind may need more groups than this lower bound. Actual slot
	// exhaustion refuses admission atomically instead of overwriting live data.
	if c.DerivedSeconds/c.BucketSeconds+2 > int64(c.Slots/2) {
		return errors.New("group retention window exceeds available raw/derived slots")
	}
	return nil
}

// ArchivePublicationBound closes archive segments before their atomic custody
// publication becomes a long shared-writer operation. It changes packaging,
// never capture, byte completeness or the segment's atomic commitment proof.
func (c Config) ArchivePublicationBound() int {
	if c.ArchiveMaxRecords > 0 {
		return c.ArchiveMaxRecords
	}
	return 256
}
