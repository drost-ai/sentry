package archive

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const copyBudget = 8
const maxCopyAttempts = 64

func (c *Custody) isolationLimit() int {
	if c.IsolationLimit == 0 {
		return copyBudget
	}
	return c.IsolationLimit
}

// ProtectedCopyRetry is an offline operator authorization, bound to one source
// proof, catalog and recovery history. ExpectedLimit identifies this renewal;
// repeating it cannot grant another budget, including after publication.
type ProtectedCopyRetry struct {
	Format        string `json:"format"`
	CatalogID     string `json:"catalog_id"`
	History       string `json:"history"`
	EvidenceID    string `json:"evidence_id"`
	Group         string `json:"group"`
	SegmentID     string `json:"segment_id"`
	VersionID     string `json:"version_id"`
	Revision      int    `json:"custody_revision"`
	ExpectedLimit int    `json:"expected_attempt_limit"`
	Reason        string `json:"reason"`
}

type ProtectedCopyRetryResult struct {
	EvidenceID     string `json:"evidence_id"`
	Replacement    string `json:"replacement_segment,omitempty"`
	AttemptLimit   int    `json:"attempt_limit"`
	Attempts       int    `json:"attempts"`
	AlreadyApplied bool   `json:"already_applied"`
}

func copyHistory(st *store.Store) string {
	if v := st.Incarnation(); v != "" {
		return v
	}
	return "original"
}

// InspectProtectedCopy supplies the exact preconditions for a reviewable retry.
// The local caller must own the stopped catalog, just as for admin recovery.
func InspectProtectedCopy(st *store.Store, id string) (r ProtectedCopyRetry, err error) {
	if !contract.ValidEvidenceID(id) {
		return r, fmt.Errorf("invalid evidence ID")
	}
	err = st.View(func(tx *store.Tx) error {
		c, err := GetCustody(tx, id)
		if err != nil {
			return err
		}
		if c == nil {
			return contract.Errorf(contract.ErrNotFound, "evidence not found within retained history")
		}
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		if g == nil {
			return fmt.Errorf("evidence is not a native group exception")
		}
		r = ProtectedCopyRetry{Format: "drost.sentry.protected-copy-retry.v1", CatalogID: st.CatalogID(), History: copyHistory(st), EvidenceID: id, Group: g.ID, SegmentID: c.SegmentID, VersionID: c.VersionID, Revision: c.Revision(), ExpectedLimit: c.isolationLimit()}
		return nil
	})
	return r, err
}

func (r ProtectedCopyRetry) Validate() error {
	if r.Format != "drost.sentry.protected-copy-retry.v1" || !contract.ValidID("ct", r.CatalogID) || r.History == "" || !contract.ValidEvidenceID(r.EvidenceID) || !contract.ValidID("sg", r.SegmentID) || r.VersionID == "" || len(r.VersionID) > 1024 || r.Revision < 1 || r.ExpectedLimit < copyBudget || r.ExpectedLimit >= maxCopyAttempts || r.ExpectedLimit%copyBudget != 0 || strings.TrimSpace(r.Reason) == "" || len(r.Reason) > 1024 || !utf8.ValidString(r.Reason) {
		return fmt.Errorf("invalid protected-copy retry authorization; inspect current state and supply a reason (up to 1024 UTF-8 bytes)")
	}
	return nil
}

func RetryProtectedCopy(st *store.Store, r ProtectedCopyRetry) (out ProtectedCopyRetryResult, err error) {
	if err := r.Validate(); err != nil {
		return out, err
	}
	err = st.Update(func(tx *store.Tx) error {
		out = ProtectedCopyRetryResult{}
		if r.CatalogID != st.CatalogID() || r.History != copyHistory(st) {
			return contract.Errorf(contract.ErrStaleRevision, "authorization names another catalog or recovery history")
		}
		c, err := GetCustody(tx, r.EvidenceID)
		if err != nil {
			return err
		}
		if c == nil {
			return contract.Errorf(contract.ErrNotFound, "evidence not found within retained history")
		}
		// The renewed limit persists with custody. Its previous value is the
		// idempotency generation, so an old command cannot reset a used budget.
		if c.isolationLimit() == r.ExpectedLimit+copyBudget {
			bound := c.SegmentID == r.SegmentID && c.VersionID == r.VersionID && c.Revision() == r.Revision
			if bound {
				g, err := tx.EvidenceGroupFor(r.EvidenceID)
				if err != nil {
					return err
				}
				bound = g != nil && g.ID == r.Group
			}
			if !bound {
				s, err := GetSegment(tx, c.SegmentID)
				if err != nil {
					return err
				}
				src := (*IsolatedCopySource)(nil)
				if s != nil {
					src = s.IsolatedCopy
				}
				bound = src != nil && src.EvidenceID == r.EvidenceID && src.Group == r.Group && src.SegmentID == r.SegmentID && src.VersionID == r.VersionID && src.Revision == r.Revision
			}
			if !bound {
				return contract.Errorf(contract.ErrStaleRevision, "protected copy source changed")
			}
			out = ProtectedCopyRetryResult{r.EvidenceID, c.ReplacementSegment, c.isolationLimit(), c.IsolationAttempts, true}
			return nil
		}
		if c.isolationLimit() != r.ExpectedLimit || c.IsolationAttempts != r.ExpectedLimit || c.ReplacementSegment != "" || c.State != contract.ArchiveCommitted || c.SegmentID != r.SegmentID || c.VersionID != r.VersionID || c.Revision() != r.Revision {
			return contract.Errorf(contract.ErrStaleRevision, "copy source or exhausted budget changed; inspect it again")
		}
		g, err := tx.EvidenceGroupFor(r.EvidenceID)
		if err != nil {
			return err
		}
		needs, err := tx.GroupNeedsRaw(r.EvidenceID)
		if err != nil {
			return err
		}
		if g == nil || g.ID != r.Group || g.RawRetiredAt != nil || !needs {
			return contract.Errorf(contract.ErrConflict, "current raw protection no longer requires this copy")
		}
		source, err := GetSegment(tx, c.SegmentID)
		if err != nil {
			return err
		}
		if source == nil || source.State != StateCommitted || source.Unbound || source.VersionID != c.VersionID || source.Target != c.Target {
			return store.ErrIntegrity
		}
		c.IsolationLimit = r.ExpectedLimit + copyBudget
		a := &Archiver{st: st}
		id, err := a.queueIsolatedCopy(tx, g.ID, c)
		if err != nil {
			return err
		}
		if err := tx.Audit(contract.AuditEntry{Principal: "operator-local", Operation: "archive.protected_copy.retry", Subject: r.EvidenceID, Outcome: "allowed", Reason: r.Reason}); err != nil {
			return err
		}
		out = ProtectedCopyRetryResult{r.EvidenceID, id, c.isolationLimit(), c.IsolationAttempts, false}
		return nil
	})
	return out, err
}
