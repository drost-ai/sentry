package writerdiag

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBucketReadAuditUsesWindowAndDoesNotLeakUnknownLabels(t *testing.T) {
	Enable(true)
	defer Enable(false)
	stop, err := StartBucketAudit([]string{"records"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	read := BeginBucketRead(ClassArchive, "records", "batch", 7)
	read()
	unknown := BeginBucketRead(ClassArchive, "secret-unknown-label", "point", 1)
	unknown()
	s := Take().BucketAudit
	if s == nil || len(s.Reads) != 1 || s.UnlistedReads != 1 || s.Reads[0].Calls != 1 || s.Reads[0].Keys != 7 || s.Reads[0].Class != ClassArchive || s.Reads[0].Bucket != "records" || s.Reads[0].Nanos < 0 {
		t.Fatal("read attribution missing or ambiguous", s)
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "secret-unknown-label") {
		t.Fatal("unknown read label leaked")
	}
	late := BeginBucketRead(ClassArchive, "records", "point", 1)
	stop()
	replacement, err := StartBucketAudit([]string{"records"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement()
	late()
	if got := Take().BucketAudit; len(got.Reads) != 0 || got.UnlistedReads != 0 {
		t.Fatal("old read moved into replacement audit window", got)
	}
}

func TestBucketReadAuditDisabledAndReset(t *testing.T) {
	Enable(true)
	defer Enable(false)
	stop, err := StartBucketAudit([]string{"records"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	BeginBucketRead(ClassOther, "records", "point", 1)()
	Reset()
	if got := Take().BucketAudit; len(got.Reads) != 0 || got.UnlistedReads != 0 {
		t.Fatal("read counters did not reset")
	}
	Enable(false)
	BeginBucketRead(ClassOther, "records", "point", 1)()
	if got := Take().BucketAudit; len(got.Reads) != 0 {
		t.Fatal("disabled diagnostics retained read work")
	}
}

func TestBucketReadAuditAccountsMultiGroupAndRejectsUnknownOperations(t *testing.T) {
	Enable(true)
	defer Enable(false)
	stop, err := StartBucketAudit([]string{"records"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	BeginBucketRead(ClassArchive, "records", "native_multi_overlay", 256)()
	BeginBucketRead(ClassArchive, "records", "private-unknown-operation", 1)()
	got := Take().BucketAudit
	if got == nil || len(got.Reads) != 1 || got.Reads[0].Operation != "native_multi_overlay" || got.Reads[0].Calls != 1 || got.Reads[0].Keys != 256 || got.UnlistedReads != 1 {
		t.Fatalf("omitted or mislabelled backend work: %+v", got)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "private-unknown-operation") {
		t.Fatal("unbounded operation label leaked")
	}
}

func TestNativeBatchReadOperationIsAccounted(t *testing.T) {
	Enable(true)
	defer Enable(false)
	stop, err := StartBucketAudit([]string{"records"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	BeginBucketRead(ClassArchive, "records", "native_multi", 256)()
	got := Take().BucketAudit
	if got == nil || got.UnlistedReads != 0 || len(got.Reads) != 1 || got.Reads[0].Operation != "native_multi" || got.Reads[0].Keys != 256 {
		t.Fatal("native-only batch attribution omitted", got)
	}
}
