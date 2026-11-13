package store

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/drost-ai/sentry/internal/contract"
	"testing"
	"time"
)

func TestGroupedJournalPrunesWholeSegmentsBehindConsumer(t *testing.T) {
	e := newEnv(t)
	now := time.Now().UTC()
	s, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, Clock: func() time.Time { return now }, ProtectedConsumers: []string{"detector"}, JournalLimits: JournalLimits{RetainSeconds: 2, HardCapBytes: 1 << 20, ControlReserveBytes: 1024}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := testGroupRetention()
	c.JournalSeconds = 2
	c.MaxRecords = 3
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := s.Update(func(tx *Tx) error { return tx.MaintainJournal(64) }); err != nil {
			t.Fatal(err)
		}
	}
	for range 7 {
		if err := s.Update(func(tx *Tx) error {
			_, err := tx.AppendEvent(contract.Event{Type: "test.control", Target: "demo-web", Data: json.RawMessage(`{}`)})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	var originalBytes uint64
	if err := s.View(func(tx *Tx) error {
		originalBytes = tx.Sequence(journalBytesCounter)
		if originalBytes == 0 {
			t.Fatal("unaccounted grouped journal")
		}
		count := 0
		tx.ForEach(journalTimeIndex, "", "", func(string, []byte) error { count++; return nil })
		if count != 0 {
			t.Fatal("per-event time index survived", count)
		}
		return tx.ValidateJournalAccounting()
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Second)
	if err := s.Update(func(tx *Tx) error {
		if err := tx.SetCheckpoint("detector", 4); err != nil {
			return err
		}
		return tx.MaintainJournal(64)
	}); err != nil {
		t.Fatal(err)
	}
	// The first maintenance transaction finalizes already-closed groups at
	// its own time; that does not retroactively age them before publication.
	now = now.Add(3 * time.Second)
	if err := s.Update(func(tx *Tx) error { return tx.MaintainJournal(64) }); err != nil {
		t.Fatal(err)
	}
	var collectible []string
	if err := s.View(func(tx *Tx) error {
		head, floor := tx.Head()
		if head != 7 || floor != 3 {
			t.Fatal("floor split group or passed consumer", head, floor)
		}
		if tx.Sequence(journalBytesCounter) >= originalBytes {
			t.Fatal("retired bytes not removed")
		}
		var err error
		collectible, err = tx.JournalGroupsForCollection(8)
		if len(collectible) != 1 {
			t.Fatal(collectible)
		}
		if err != nil {
			return err
		}
		return tx.ValidateJournalAccounting()
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := s.ReadEvents(0, 10, 100, nil); !errors.Is(err, ErrCursorExpired) {
		t.Fatal("old cursor falsely accepted", err)
	}
	events, last, _, floor, err := s.ReadEvents(3, 10, 100, nil)
	if err != nil || len(events) != 4 || last != 7 || floor != 3 {
		t.Fatal(events, last, floor, err)
	}
	for _, id := range collectible {
		for range 2 {
			if err := s.CollectJournalGroup(context.Background(), id, func(*Tx) error { return nil }); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.Update(func(tx *Tx) error {
		if err := tx.SetCheckpoint("detector", 7); err != nil {
			return err
		}
		return tx.MaintainJournal(64)
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Second)
	if err := s.Update(func(tx *Tx) error { return tx.MaintainJournal(64) }); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		_, floor := tx.Head()
		if floor != 7 || tx.Sequence(journalBytesCounter) != 0 {
			t.Fatal("journal did not drain", floor, tx.Sequence(journalBytesCounter))
		}
		return tx.ValidateJournalAccounting()
	}); err != nil {
		t.Fatal(err)
	}
}
func TestGroupedJournalPreservesLegacyBoundaryAndClockRollback(t *testing.T) {
	e := newEnv(t)
	now := time.Now().UTC()
	s, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, Clock: func() time.Time { return now }, JournalLimits: JournalLimits{RetainSeconds: 2}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for range 3 {
		if err := s.Update(func(tx *Tx) error { _, err := tx.AppendEvent(contract.Event{Type: "legacy"}); return err }); err != nil {
			t.Fatal(err)
		}
	}
	c := testGroupRetention()
	c.JournalSeconds = 2
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := s.Update(func(tx *Tx) error { return tx.MaintainJournal(64) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Update(func(tx *Tx) error { _, err := tx.AppendEvent(contract.Event{Type: "new"}); return err }); err != nil {
		t.Fatal(err)
	}
	now = now.Add(-time.Hour)
	if err := s.Update(func(tx *Tx) error { return tx.MaintainJournal(64) }); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		_, floor := tx.Head()
		if floor != 0 {
			t.Fatal("clock rollback retired journal", floor)
		}
		return tx.ValidateJournalAccounting()
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour + 5*time.Second)
	if err := s.Update(func(tx *Tx) error { return tx.MaintainJournal(64) }); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		_, floor := tx.Head()
		if floor != 3 {
			t.Fatal("legacy boundary not pruned exactly", floor)
		}
		return tx.ValidateJournalAccounting()
	}); err != nil {
		t.Fatal(err)
	}
}

// Grouped history is retired a whole group at a time, one age limit after the
// group seals. The state must say when the oldest group is due, by the same
// rule retirement uses, so health does not call the normal overrun of the
// oldest event (up to one group span) a breach.
func TestGroupedJournalStateReportsWhenItsOldestGroupIsDue(t *testing.T) {
	e := newEnv(t)
	now := time.Now().UTC().Truncate(time.Second)
	s, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, Clock: func() time.Time { return now }, ProtectedConsumers: []string{"detector"}, JournalLimits: JournalLimits{RetainSeconds: 60, HardCapBytes: 1 << 20, ControlReserveBytes: 1024}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := testGroupRetention()
	c.JournalSeconds = 60
	c.MaxRecords = 3
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	maintain := func() {
		t.Helper()
		if err := s.Update(func(tx *Tx) error { return tx.MaintainJournal(64) }); err != nil {
			t.Fatal(err)
		}
	}
	appendEvents := func(n int) {
		t.Helper()
		for range n {
			if err := s.Update(func(tx *Tx) error {
				_, err := tx.AppendEvent(contract.Event{Type: "test.control", Target: "demo-web", Data: json.RawMessage(`{}`)})
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	state := func() JournalState {
		t.Helper()
		js, err := s.JournalState()
		if err != nil {
			t.Fatal(err)
		}
		return js
	}
	for range 3 {
		maintain()
	}
	if js := state(); js.GroupedAgeDueAt != nil {
		t.Fatal("an empty journal has no due group", js.GroupedAgeDueAt)
	}
	opened := now
	appendEvents(3)
	// Still open: due one limit after its bucket ends.
	if js := state(); js.GroupedAgeDueAt == nil || !js.GroupedAgeDueAt.Equal(opened.Add(time.Duration(c.BucketSeconds+60)*time.Second)) || js.GroupedAgeLimitSeconds != 60 {
		t.Fatalf("open group due time %+v", js.GroupedAgeDueAt)
	}
	now = now.Add(10 * time.Second)
	appendEvents(1) // closes the first group
	maintain()      // seals it at this instant
	sealed := now
	js := state()
	if js.GroupedAgeDueAt == nil || !js.GroupedAgeDueAt.Equal(sealed.Add(60*time.Second)) || js.OldestRetainedAt == nil || !js.OldestRetainedAt.Equal(opened) {
		t.Fatalf("sealed group due %v oldest %v, sealed at %v", js.GroupedAgeDueAt, js.OldestRetainedAt, sealed)
	}
	// The oldest event is past the age limit, its group is not due yet.
	now = opened.Add(65 * time.Second)
	maintain()
	if js := state(); js.Floor != 0 || !now.Before(*js.GroupedAgeDueAt) || !js.OldestRetainedAt.Before(now.Add(-60*time.Second)) {
		t.Fatalf("fixture: oldest event over the limit inside a group that is not due: %+v", js)
	}
	// Past due with a consumer holding it back: the due time stays in the
	// past, which is the real breach health reports.
	now = sealed.Add(120 * time.Second)
	maintain()
	if js := state(); js.Floor != 0 || !now.After(*js.GroupedAgeDueAt) {
		t.Fatalf("a held-back due group must stay reported: %+v", js)
	}
	// Released: retirement moves the floor and the next group becomes the one
	// that is due.
	if err := s.Update(func(tx *Tx) error {
		if err := tx.SetCheckpoint("detector", 4); err != nil {
			return err
		}
		return tx.MaintainJournal(64)
	}); err != nil {
		t.Fatal(err)
	}
	if js := state(); js.Floor != 3 || js.GroupedAgeDueAt == nil || !js.GroupedAgeDueAt.After(now) {
		t.Fatalf("after retirement the state follows the next group: floor %d due %v now %v", js.Floor, js.GroupedAgeDueAt, now)
	}
}

// Schema 31 is the on-disk fence for HTTP evidence groups: a schema-30
// catalog is upgraded on open, and this binary refuses a schema it does not
// know, which is how a schema-30 binary refuses a catalog written by this one.
func TestSchema31FencesBinariesWithoutHTTPGroups(t *testing.T) {
	if SchemaVersion != 31 {
		t.Fatalf("this test describes schema 31, the binary is at %d", SchemaVersion)
	}
	e := newEnv(t)
	s := e.open(t, nil)
	if err := s.Update(func(tx *Tx) error { return tx.PutRaw(bucketMeta, "schema_version", []byte("30")) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = e.open(t, nil)
	if s.Recovery().UpgradedFrom != 30 {
		t.Fatal("a schema-30 catalog was not upgraded", s.Recovery().UpgradedFrom)
	}
	if err := s.Update(func(tx *Tx) error {
		if got := string(tx.GetRaw(bucketMeta, "schema_version")); got != "31" {
			t.Fatal("schema after upgrade", got)
		}
		// What an older binary sees when it meets a newer catalog.
		return tx.PutRaw(bucketMeta, "schema_version", []byte("32"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if again, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation}); err == nil {
		again.Close()
		t.Fatal("a catalog with a newer schema was opened")
	}
}
