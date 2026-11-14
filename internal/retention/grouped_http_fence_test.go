package retention_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

// commitComposed commits a record with its body in one transaction, as the
// inline commit composition does. Only such a record can take its body rows
// into an HTTP group.
func (e *env) commitComposed(uri string, body []byte) string {
	e.t.Helper()
	e.seq++
	rec := record(e.binding, e.epoch, e.seq, e.now(), uri, body)
	res, err := e.st.CommitRecordsWithInline(e.binding, []*contract.ProducerRecord{rec},
		[]store.InlineBlob{{Epoch: e.epoch, Seq: e.seq, Part: contract.PartRequestBody, SHA256: sum(body), Data: body}}, []int{0}, e.ing.Project)
	if err != nil || len(res) != 1 || res[0].Err != nil {
		e.t.Fatalf("composed commit: %v %+v", err, res)
	}
	return res[0].Receipt.EvidenceID
}

// A body staged before its record's commit, or held as a file, keeps the
// whole record on the ordinary path even with admission on: its blob rows
// already exist as ordinary rows.
func TestRecordWithAnEarlierStagedBodyStaysOrdinary(t *testing.T) {
	e := newEnv(t)
	e.groupedHTTP = true
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 64, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	composed := e.commitComposed("/api/items/composed", []byte("composed body"))
	stagedEarlier := e.commitInline("/api/items/staged", []byte("catalog body staged in an earlier transaction"))
	fileBacked := e.commit("/api/items/file", bytes.Repeat([]byte("file body "), store.CatalogBodyMax/8))
	if err := e.st.View(func(tx *store.Tx) error {
		for id, want := range map[string]bool{composed: true, stagedEarlier: false, fileBacked: false} {
			g, err := tx.EvidenceGroupFor(id)
			if err != nil {
				return err
			}
			if (g != nil) != want {
				t.Fatalf("%s grouped %v, want %v", id, g != nil, want)
			}
			blobs, err := tx.BlobRowGroups(id)
			if err != nil {
				return err
			}
			for part, where := range blobs {
				if want && where != [3]string{g.DerivedID(), g.RawID(), g.DerivedID()} {
					t.Fatalf("composed record: blob rows of %s in %q", part, where)
				}
				if !want && where != [3]string{} {
					t.Fatalf("an ordinary record has blob rows of %s in a group: %q", part, where)
				}
			}
			if len(blobs) != 1 {
				t.Fatalf("%s: %d body parts", id, len(blobs))
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{composed: "composed body", stagedEarlier: "catalog body staged in an earlier transaction"} {
		r, err := e.st.OpenBody(id, contract.PartRequestBody)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		r.Close()
		if err != nil || string(got) != want {
			t.Fatalf("body of %s: %q %v", id, got, err)
		}
	}
}

// Backup does not understand HTTP groups (it reads HTTP rows and blob
// digests from their ordinary locations only), so on a catalog marked as one
// that may hold them it must refuse, not write an incomplete copy that looks
// complete. The refusal follows the durable marker: it holds with admission
// off, and it leaves nothing behind. An unmarked catalog is unaffected.
func TestBackupIsRefusedOnACatalogThatMayHoldHTTPGroups(t *testing.T) {
	e := newEnv(t)
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 64, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	e.commitComposed("/api/items/before", []byte("ordinary body"))
	backup := func(name string) error {
		dir := filepath.Join(t.TempDir(), name)
		_, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st}, dir)
		if err != nil {
			if entries, statErr := os.ReadDir(dir); statErr == nil && len(entries) > 0 {
				t.Fatalf("a refused backup left %d entries behind", len(entries))
			}
		}
		return err
	}
	if err := backup("unmarked"); err != nil {
		t.Fatal("backup of a catalog that never enabled the prototype:", err)
	}
	e.groupedHTTP = true
	e.reopen()
	// Marked at open, before any HTTP group exists.
	if err := backup("marked-empty"); !errors.Is(err, store.ErrHTTPGroupsUnsupported) {
		t.Fatal("backup of a marked catalog without groups:", err)
	}
	e.commitComposed("/api/items/grouped", []byte("grouped body"))
	if err := backup("marked"); !errors.Is(err, store.ErrHTTPGroupsUnsupported) {
		t.Fatal("backup of a catalog holding an HTTP group:", err)
	}
	e.groupedHTTP = false
	e.reopen()
	if err := backup("admission-off"); !errors.Is(err, store.ErrHTTPGroupsUnsupported) {
		t.Fatal("backup after reopening with admission off:", err)
	}
	if err := e.st.Snapshot(ctx, func(*store.Tx, catalog.Tx, []string) error {
		t.Fatal("a snapshot of a marked catalog reached its reader")
		return nil
	}); !errors.Is(err, store.ErrHTTPGroupsUnsupported) {
		t.Fatal("snapshot after reopening with admission off:", err)
	}
}
