package archive_test

import (
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// A protected record's custody history keeps growing after it was protected
// (every requeue, overdue or recovery adds a revision, and none can be
// refused). Its reservation, taken at protection with 64 KiB of headroom,
// did not follow: the bytes were pinned without being counted, and in a
// runtime that keeps custody rows in groups a copy that outgrew its
// reservation was refused and held its whole group back. Now the budget is
// charged for the growth as it happens, the group retires normally, the
// whole history is kept, and the release returns every byte.
func TestProtectedRecordWhoseHistoryOutgrowsItsReservationStaysCounted(t *testing.T) {
	e, ids, group := nativeRetirementReviewEnv(t)
	keep := ids[0]
	if err := e.st.Update(func(tx *store.Tx) error { return tx.ProtectGroupEvidence(keep, "citation", "growth", false) }); err != nil {
		t.Fatal(err)
	}
	usage := func() store.GroupProtectionStatus {
		t.Helper()
		var st store.GroupProtectionStatus
		if err := e.st.View(func(tx *store.Tx) error {
			var err error
			st, _, err = tx.GroupProtectionUsage()
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return st
	}
	admitted := usage()
	if admitted.Records != 1 || admitted.GrownBytes != 0 {
		t.Fatalf("fixture: %+v", admitted)
	}
	// About 100 KB of custody history, well past the 64 KiB headroom.
	reason := strings.Repeat("reconciliation found the archived version and kept it; ", 4)
	for batch := 0; batch < 4; batch++ {
		if err := e.st.Update(func(tx *store.Tx) error {
			for range 64 {
				c, err := archive.GetCustody(tx, keep)
				if err != nil {
					return err
				}
				if err := archive.AppendRevision(tx, c, contract.ArchiveCommitted, contract.CustodyCommitted, c.SegmentID, reason); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	charged := usage()
	if charged.Records != 1 || charged.GrownBytes <= 0 || charged.ReservedBytes != admitted.ReservedBytes+charged.GrownBytes {
		t.Fatalf("after the history grew: %+v (admitted %+v)", charged, admitted)
	}
	e.advance(70 * time.Second)
	retired := false
	for range 3 {
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			retired = err == nil && out.Raw == 3
			return err
		}); err != nil {
			t.Fatalf("retirement of a group whose protected record outgrew its reservation: %v", err)
		}
		if retired {
			break
		}
	}
	if !retired {
		t.Fatal("the group was not retired")
	}
	if grown := usage(); grown.Records != 1 || grown.GrownBytes < charged.GrownBytes || grown.ReservedBytes != admitted.ReservedBytes+grown.GrownBytes {
		t.Fatalf("after retirement: %+v (charged before %+v)", grown, charged)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		meta, err := tx.MetadataRecord(keep)
		if err != nil {
			return err
		}
		if !meta.Found {
			t.Fatal("the protected record was not kept")
		}
		c, err := archive.GetCustody(tx, keep)
		if err != nil {
			return err
		}
		if c == nil || len(c.History) < 4*64 {
			t.Fatal("the custody history was not kept whole")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return tx.ReleaseGroupEvidence(keep, "citation", "growth") }); err != nil {
		t.Fatal(err)
	}
	if released := usage(); released.Records != 0 || released.ReservedBytes != 0 || released.GrownBytes != 0 {
		t.Fatalf("after release: %+v", released)
	}
}
