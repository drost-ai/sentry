package writerdiag

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBucketAuditBoundedWindowAndAllowlist(t *testing.T) {
	Enable(true)
	defer Enable(false)
	stop, err := StartBucketAudit([]string{"records"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	RecordCommittedBuckets(ClassMetadata, []BucketWrite{{Bucket: "records", Puts: 2, ValueBytes: 100}, {Bucket: "sensitive-unlisted-token", Puts: 3}})
	s := Take().BucketAudit
	if s == nil || s.Transactions != 1 || s.UnlistedMutations != 3 || len(s.Writes) != 1 || s.Writes[0].ValueBytes != 100 {
		t.Fatal(s)
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "sensitive-unlisted-token") {
		t.Fatal("unlisted namespace disclosed")
	}
	if _, err := StartBucketAudit([]string{"records"}, time.Minute); err == nil {
		t.Fatal("overlapping audit accepted")
	}
	before := s.NotAfter
	Reset()
	s = Take().BucketAudit
	if s.Transactions != 0 || !s.NotAfter.Equal(before) {
		t.Fatal("reset extended window or kept counters", s)
	}
	stop()
	if BucketAuditEnabled() {
		t.Fatal("stopped audit remains enabled")
	}
	RecordCommittedBuckets(ClassOther, []BucketWrite{{Bucket: "records", Puts: 9}})
	if Take().BucketAudit.Transactions != 0 {
		t.Fatal("stopped audit accepted commit")
	}
	replacement, err := StartBucketAudit([]string{"records"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement()
	stop()
	RecordCommittedBuckets("unrecognized-private-class", []BucketWrite{{Bucket: "records", Puts: 1}})
	s = Take().BucketAudit
	if len(s.Writes) != 1 || s.Writes[0].Class != ClassOther {
		t.Fatal("old stop closed replacement or class was disclosed", s)
	}
}

func TestBucketAuditRejectsUnboundedSettingsAndExpires(t *testing.T) {
	for _, c := range []struct {
		names    []string
		duration time.Duration
	}{
		{nil, time.Second}, {[]string{"records", "records"}, time.Second},
		{[]string{"Records"}, time.Second}, {[]string{"target/key"}, time.Second},
		{[]string{"records"}, 0}, {[]string{"records"}, 11 * time.Minute},
	} {
		if stop, err := StartBucketAudit(c.names, c.duration); err == nil {
			stop()
			t.Fatal("invalid window accepted", c)
		}
	}
	names := make([]string, 129)
	for i := range names {
		names[i] = fmt.Sprintf("bucket_%d", i)
	}
	if stop, err := StartBucketAudit(names, time.Second); err == nil {
		stop()
		t.Fatal("unbounded namespaces accepted")
	}
	Enable(true)
	defer Enable(false)
	stop, err := StartBucketAudit([]string{"records"}, time.Nanosecond)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	RecordCommittedBuckets(ClassOther, []BucketWrite{{Bucket: "records", Puts: 1}})
	if BucketAuditEnabled() || Take().BucketAudit.Transactions != 0 {
		t.Fatal("expired audit accepted data")
	}
}

func TestBucketAuditDisabledAndConcurrentSnapshots(t *testing.T) {
	Enable(false)
	stop, err := StartBucketAudit([]string{"records"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	RecordCommittedBuckets(ClassOther, []BucketWrite{{Bucket: "records", Puts: 10}})
	if Take().BucketAudit.Transactions != 0 {
		t.Fatal("global diagnostics disabled but data recorded")
	}
	Enable(true)
	defer Enable(false)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				RecordCommittedBuckets(ClassOther, []BucketWrite{{Bucket: "records", Puts: 1}})
				Take()
			}
		}()
	}
	wg.Wait()
	s := Take().BucketAudit
	if s.Transactions != 800 || len(s.Writes) != 1 || s.Writes[0].Puts != 800 {
		t.Fatal("lost or duplicated commits", s)
	}
}

func TestBucketAuditCapturedWindowNeverMovesACommitToItsSuccessor(t *testing.T) {
	Enable(true)
	defer Enable(false)
	stop, err := StartBucketAudit([]string{"records"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	old := ActiveBucketAudit()
	stop()
	replacement, err := StartBucketAudit([]string{"records"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement()
	old.RecordCommitted(ClassOther, []BucketWrite{{Bucket: "records", Puts: 99}})
	if Take().BucketAudit.Transactions != 0 {
		t.Fatal("old commit contaminated a replacement window")
	}
	ActiveBucketAudit().RecordCommitted(ClassOther, []BucketWrite{{Bucket: "records", Puts: 1}})
	if s := Take().BucketAudit; s.Transactions != 1 || s.Writes[0].Puts != 1 {
		t.Fatal(s)
	}
}

func TestQualificationBucketAuditCoversLargerCompiledNamespaceSet(t *testing.T) {
	names := make([]string, 256)
	for i := range names {
		names[i] = fmt.Sprintf("bucket_%d", i)
	}
	stop, err := StartQualificationBucketAudit(names, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if stop, err := StartQualificationBucketAudit(append(names, "one_too_many"), time.Second); err == nil {
		stop()
		t.Fatal("unbounded qualification namespace set accepted")
	}
	if stop, err := StartBucketAudit(names, time.Second); err == nil {
		stop()
		t.Fatal("qualification expanded ordinary debug API")
	}
}
