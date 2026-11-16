package q01bench

import (
	"errors"
	"time"
)

// catalogCrashProfile is the recovery fault: one minute into the measured
// window every PostgreSQL process is killed at once and the server is
// started again on the same data, as when the database host or its
// container dies. The platform keeps running: it must reconnect, its
// writer must resume, and every offered record must still be committed
// exactly once. There is no operator workload in this profile: operator
// calls made during the outage would fail by design, and operator
// deadlines are qualified by the steady runs.
const catalogCrashProfile = "catalog-crash-v1"

// catalogCrashAfter is when, into the measured window, the catalog dies.
const catalogCrashAfter = time.Minute

// catalogCrashTolerance is how long after the kill the harness's own
// catalog observers (journal accounting, maintenance samples, the dataset
// guard) may fail; past it an observer error stops the run as usual.
const catalogCrashTolerance = 2 * time.Minute

// catalogCrash records the fault and the recovery the run observed.
type catalogCrash struct {
	DueAt       time.Time  `json:"due_at"`
	KilledAt    *time.Time `json:"killed_at,omitempty"`
	AcceptingAt *time.Time `json:"accepting_at,omitempty"`
	// JournalBefore is how far the journal had been read when the catalog
	// died; JournalAdvancedAt is the first successful read after the
	// restart that went past it, so new commits were being made again.
	JournalBefore     uint64     `json:"journal_scanned_before"`
	JournalAdvancedAt *time.Time `json:"journal_advanced_at,omitempty"`
	JournalAdvancedTo uint64     `json:"journal_advanced_to,omitempty"`
	ObserverErrors    int        `json:"observer_errors_during_outage"`
	LastObserverError string     `json:"last_observer_error,omitempty"`
	Complete          bool       `json:"complete"`
	Scope             string     `json:"scope"`
}

func newCatalogCrash(start time.Time) *catalogCrash {
	return &catalogCrash{DueAt: start.Add(catalogCrashAfter), Scope: "every PostgreSQL process killed at once and the server restarted on the same data (WAL replay); the platform process kept running; observer errors tolerated for at most two minutes after the kill"}
}

// due reports whether the fault should be injected now.
func (c *catalogCrash) due(now time.Time) bool {
	return c != nil && c.KilledAt == nil && !now.Before(c.DueAt)
}

// tolerates reports whether a catalog observer error at now is part of the
// outage rather than a failure of the run.
func (c *catalogCrash) tolerates(now time.Time) bool {
	return c != nil && c.KilledAt != nil && now.Before(c.KilledAt.Add(catalogCrashTolerance))
}

// killed records the fault.
func (c *catalogCrash) killed(killed, accepting time.Time, scanned uint64) {
	c.KilledAt, c.AcceptingAt, c.JournalBefore = &killed, &accepting, scanned
}

// noteError records a tolerated observer error.
func (c *catalogCrash) noteError(err error) {
	c.ObserverErrors++
	c.LastObserverError = err.Error()
}

// observed records a successful journal read; the recovery is complete
// once a read after the restart has gone past where the journal stood
// when the catalog died.
func (c *catalogCrash) observed(now time.Time, scanned uint64) {
	if c == nil || c.AcceptingAt == nil || c.JournalAdvancedAt != nil || scanned <= c.JournalBefore || now.Before(*c.AcceptingAt) {
		return
	}
	c.JournalAdvancedAt, c.JournalAdvancedTo = &now, scanned
	c.Complete = true
}

// verdict is the run's guard reason when the recovery was not observed.
func (c *catalogCrash) verdict() error {
	switch {
	case c == nil:
		return nil
	case c.KilledAt == nil:
		return errors.New("the catalog was never killed")
	case !c.Complete:
		return errors.New("new commits were not observed after the catalog restarted")
	}
	return nil
}

// catalogCrashCatchUp is how soon after the first new commit an offer due
// during the outage must have been made (tests/e05 CRASH_CATCHUP_NS).
const catalogCrashCatchUp = 30 * time.Second

// lateOffer is the schedule proof's rule in a catalog crash run, the same
// as the assessor's: an offer due from the kill until the first new commit
// may be made late, but no later than catalogCrashCatchUp after that commit;
// every other offer within maxOfferScheduleLag. The generator's own pacing
// guard is looser (crashOfferLag); this rule is what the run must prove.
func (c *catalogCrash) lateOffer(due, actual int64) bool {
	if c != nil && c.KilledAt != nil && c.JournalAdvancedAt != nil {
		killed, advanced := c.KilledAt.UnixNano(), c.JournalAdvancedAt.UnixNano()
		if due >= killed && due <= advanced {
			return actual > max(due+int64(maxOfferScheduleLag), advanced+int64(catalogCrashCatchUp))
		}
	}
	return actual-due > int64(maxOfferScheduleLag)
}

// writesScheduleProof reports whether a run exports its planned measurement
// boundary, exact overrun and the harness's own offered-schedule proof:
// every run with the reference operator workload, and a reference catalog
// crash run, which has none.
func writesScheduleProof(cfg config) bool {
	return cfg.OperatorProfile == "reference-v1" || cfg.FaultProfile == catalogCrashProfile && cfg.ReferenceProfile != ""
}

// crashOfferLag is the offer lag the catalog crash allows: while
// PostgreSQL replays its WAL it takes the host's disk and much of its CPU,
// and the generator shares that host here (a deployment's producers do
// not). Zero: the generator's default. The assessor allows it only for
// offers due during the outage and keeps one second for the rest.
func crashOfferLag(cfg config) time.Duration {
	if cfg.FaultProfile == catalogCrashProfile {
		return catalogCrashTolerance
	}
	return 0
}
