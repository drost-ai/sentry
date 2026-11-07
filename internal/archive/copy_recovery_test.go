package archive_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func exhaustedProtectedCopy(t *testing.T) (*env, string, *archive.Custody, map[string]objstore.Version) {
	e, id, _, lease, original := protectedCopyFixture(t)
	foreign := map[string]objstore.Version{}
	e.ar.Faults = &archive.Faults{AfterSeal: func() error {
		c := e.custody(id)
		s := e.segment(c.ReplacementSegment)
		body := []byte("another writer's object; never replace or delete")
		v, err := e.writer.PutIfAbsent(ctx, s.ObjectKey, bytes.NewReader(body), int64(len(body)), "")
		if err == nil {
			foreign[s.ObjectKey] = v
		}
		return err
	}}
	for range 16 {
		if err := e.step(lease); err != nil {
			t.Fatal(err)
		}
		if c := e.custody(id); c.IsolationAttempts == 8 && c.ReplacementSegment == "" {
			break
		}
	}
	before := e.custody(id)
	if before.IsolationAttempts != 8 || before.ReplacementSegment != "" || len(foreign) != 8 || before.SegmentID != original.SegmentID || before.VersionID != original.VersionID {
		t.Fatal("automatic conflicts were not bounded", before, len(foreign))
	}
	return e, id, original, foreign
}

func TestProtectedCopyBudgetRecoveryIsBoundedAndReplaySafe(t *testing.T) {
	e, id, original, foreign := exhaustedProtectedCopy(t)
	req, err := archive.InspectProtectedCopy(e.st, id)
	if err != nil {
		t.Fatal(err)
	}
	req.Reason = "conflicting upstream writer removed; authorize one fresh bounded budget"
	for _, mutate := range []func(*archive.ProtectedCopyRetry){
		func(r *archive.ProtectedCopyRetry) { r.CatalogID = contract.NewID("ct") },
		func(r *archive.ProtectedCopyRetry) { r.History = "discarded-history" },
		func(r *archive.ProtectedCopyRetry) { r.Revision++ },
		func(r *archive.ProtectedCopyRetry) { r.VersionID += "-changed" },
		func(r *archive.ProtectedCopyRetry) { r.ExpectedLimit = 64 },
	} {
		bad := req
		mutate(&bad)
		if _, err := archive.RetryProtectedCopy(e.st, bad); err == nil {
			t.Fatal("stale/unbounded authorization accepted", bad)
		}
	}
	e.ar.Faults = nil
	got, err := archive.RetryProtectedCopy(e.st, req)
	if err != nil || got.AlreadyApplied || got.AttemptLimit != 16 || got.Attempts != 9 || got.Replacement == "" {
		t.Fatal(got, err)
	}
	if c := e.custody(id); c.SegmentID != original.SegmentID || c.VersionID != original.VersionID {
		t.Fatal("renewal withdrew original proof", c)
	}
	again, err := archive.RetryProtectedCopy(e.st, req)
	if err != nil || !again.AlreadyApplied || again.Replacement != got.Replacement || again.Attempts != 9 {
		t.Fatal("repeated renewal created more work", again, err)
	}
	wrongGroup := req
	wrongGroup.Group = "eg_0000000000000000"
	if _, err := archive.RetryProtectedCopy(e.st, wrongGroup); err == nil {
		t.Fatal("replay accepted another group")
	}
	// The renewal and reserved replacement survive process takeover.
	e.reopen()
	if err := e.step(e.lease("budget-recovery")); err != nil {
		t.Fatal(err)
	}
	current := e.custody(id)
	if current.SegmentID != got.Replacement || current.State != contract.ArchiveCommitted || current.IsolationLimit != 16 || current.IsolationAttempts != 9 {
		t.Fatal("recovered copy did not publish", current)
	}
	again, err = archive.RetryProtectedCopy(e.st, req)
	if err != nil || !again.AlreadyApplied || again.AttemptLimit != 16 || again.Attempts != 9 {
		t.Fatal("replay after publication renewed budget again", again, err)
	}
	for key, v := range foreign {
		if _, err := e.reader.Head(ctx, key, v.VersionID); err != nil {
			t.Fatal("foreign object touched", key, err)
		}
	}
	var audits int
	if err := e.st.View(func(tx *store.Tx) error {
		return tx.ForEach("audit", "", "", func(_ string, raw []byte) error {
			var entry contract.AuditEntry
			if err := json.Unmarshal(raw, &entry); err != nil {
				return err
			}
			if entry.Operation == "archive.protected_copy.retry" {
				audits++
			}
			return nil
		})
	}); err != nil || audits != 1 {
		t.Fatal("renewal not audited exactly once", audits, err)
	}
}

func TestProtectedCopyRenewalRequiresCurrentRawOwner(t *testing.T) {
	e, id, _, _ := exhaustedProtectedCopy(t)
	req, err := archive.InspectProtectedCopy(e.st, id)
	if err != nil {
		t.Fatal(err)
	}
	req.Reason = "repair a conflict"
	if err := e.st.Update(func(tx *store.Tx) error { return tx.ReleaseGroupEvidence(id, "hold", "one") }); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.RetryProtectedCopy(e.st, req); err == nil {
		t.Fatal("released protection resurrected")
	}
	if c := e.custody(id); c.IsolationLimit != 0 || c.IsolationAttempts != 8 || c.ReplacementSegment != "" {
		t.Fatal("failed authorization changed custody", c)
	}
}

func TestProtectedCopyRenewalRefusesNonexhaustedBudget(t *testing.T) {
	e, id, _, _, _ := protectedCopyFixture(t)
	req, err := archive.InspectProtectedCopy(e.st, id)
	if err != nil {
		t.Fatal(err)
	}
	req.Reason = "repair a conflict"
	if _, err := archive.RetryProtectedCopy(e.st, req); err == nil {
		t.Fatal("nonexhausted budget renewed")
	}
}
