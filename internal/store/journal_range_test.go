package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func journalRangeFixture(t *testing.T, n int) (*Store, []JournalGroup) {
	t.Helper()
	return journalRangeSizedFixture(t, n, 3)
}

func journalRangeSizedFixture(t *testing.T, n, events int) (*Store, []JournalGroup) {
	t.Helper()
	e := newEnv(t)
	s := e.open(t, nil)
	t.Cleanup(func() { s.Close() })
	c := testGroupRetention()
	c.Slots = 512
	c.MaxRecords = 100000
	c.JournalSeconds = 600
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	for range n {
		if err := s.Update(func(tx *Tx) error {
			for range events {
				if _, err := tx.AppendEvent(contract.Event{Type: "test.control", Target: "demo-web", Data: json.RawMessage(`{}`)}); err != nil {
					return err
				}
			}
			return tx.sealJournalGroup(true)
		}); err != nil {
			t.Fatal(err)
		}
	}
	for range n/64 + 1 {
		if err := s.Update(func(tx *Tx) error { return tx.finalizeJournalGroups(64) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	var groups []JournalGroup
	after := ""
	for {
		var page []JournalGroup
		if err := s.View(func(tx *Tx) error { var err error; page, err = tx.JournalRangeCandidates(after, 64); return err }); err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		groups = append(groups, page...)
		after = page[len(page)-1].ID
	}
	if len(groups) != n {
		t.Fatal("wrong actual journal group count", len(groups), n)
	}
	return s, groups
}

func certifyJournalRanges(t *testing.T, s *Store, groups []JournalGroup) {
	t.Helper()
	for _, g := range groups {
		p, err := s.PrepareJournalRange(context.Background(), g.ID)
		if err != nil || p == nil {
			t.Fatal("actual journal certification failed", g.ID, p, err)
		}
		if err := s.PublishJournalRange(p, func(*Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
}

func TestJournalRangePreservesExactScansAndLegacyOverride(t *testing.T) {
	s, groups := journalRangeFixture(t, 8)
	certifyJournalRanges(t, s, groups)
	key := seqKey(groups[3].First)
	if err := s.Update(func(tx *Tx) error { return tx.PutLegacyRaw(bucketJournal, key, []byte("legacy override")) }); err != nil {
		t.Fatal(err)
	}
	runtime := s.keyFilters.Load()
	read := func(o catalog.ScanOptions, observe bool) ([]string, [][]string, error) {
		var rows []string
		var selected [][]string
		err := s.View(func(tx *Tx) error {
			var wrapped *pendingScanObservedTx
			if observe {
				raw := tx.btx
				wrapped = &pendingScanObservedTx{Tx: raw, GroupTx: raw.(catalog.GroupTx), GroupMembershipTx: raw.(catalog.GroupMembershipTx), GroupSubsetScanner: raw.(catalog.GroupSubsetScanner), GroupWorkReporter: raw.(catalog.GroupWorkReporter)}
				tx.btx = wrapped
			}
			err := tx.scanCommitted(bucketJournal, o, func(k, v []byte) error { rows = append(rows, string(k)+"="+string(v)); return nil })
			if wrapped != nil {
				selected = wrapped.selected
			}
			return err
		})
		return rows, selected, err
	}
	for _, o := range []catalog.ScanOptions{{}, {Prefix: []byte(key)}, {Start: []byte(key), Exclusive: true}, {Start: []byte(key), Reverse: true, Exclusive: true}} {
		s.keyFilters.Store(nil)
		want, _, err := read(o, false)
		s.keyFilters.Store(runtime)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := read(o, true)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("journal routing changed exact scan", o, len(got), len(want), err)
		}
	}
	_, selected, err := read(catalog.ScanOptions{Prefix: []byte(key)}, true)
	if err != nil || len(selected) != 1 || !reflect.DeepEqual(selected[0], []string{groups[3].ID}) {
		t.Fatal("journal scan probed unrelated physical groups", selected, err)
	}
}

func TestJournalRangeDoesNotHideLateOrMisplacedNativeKeys(t *testing.T) {
	s, groups := journalRangeFixture(t, 3)
	certifyJournalRanges(t, s, groups)
	late := seqKey(999)
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		return g.PutGroup(groups[0].ID, bucketJournal, []byte(late), []byte("late actual key"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		var got string
		err := tx.scanCommitted(bucketJournal, catalog.ScanOptions{Prefix: []byte(late)}, func(_, v []byte) error { got = string(v); return nil })
		if got != "late actual key" {
			t.Error("old journal range hid native insertion", got)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PrepareJournalRange(context.Background(), groups[0].ID); !errors.Is(err, ErrIntegrity) {
		t.Fatal("inconsistent actual keys were recertified", err)
	}
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		value, err := g.GetGroup(groups[1].ID, bucketJournal, []byte(seqKey(groups[1].First)))
		if err != nil {
			return err
		}
		return g.PutGroup(groups[2].ID, bucketJournal, []byte(seqKey(groups[1].First)), value)
	}); err != nil {
		t.Fatal(err)
	}
	err := s.View(func(tx *Tx) error {
		return tx.scanCommitted(bucketJournal, catalog.ScanOptions{Prefix: []byte(seqKey(groups[1].First))}, func(_, _ []byte) error { return nil })
	})
	if !errors.Is(err, catalog.ErrDuplicateGroupedKey) {
		t.Fatal("misplaced duplicate journal key lost synchronous error", err)
	}
}

func TestJournalRangeRejectsChangedKeysHistoryAndOwner(t *testing.T) {
	s, groups := journalRangeFixture(t, 3)
	p, err := s.PrepareJournalRange(context.Background(), groups[0].ID)
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		return g.PutGroup(groups[0].ID, bucketJournal, []byte(seqKey(999)), []byte("late"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PublishJournalRange(p, func(*Tx) error { return nil }); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("stale native journal range published", err)
	}
	p, err = s.PrepareJournalRange(context.Background(), groups[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("owner withdrawn")
	if err := s.PublishJournalRange(p, func(*Tx) error { return refused }); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_journalrangechanged"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PublishJournalRange(p, func(*Tx) error { return nil }); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("discarded history range published", err)
	}
}

func TestJournalRangeCostAsRetainedHistoryGroupsGrow(t *testing.T) {
	type cost struct {
		Groups       int
		Selected     int
		NativeReads  uint64
		NativeWrites uint64
		HeldNS       int64
		HeadBytes    int
	}
	var costs []cost
	for _, n := range []int{8, 64, 256} {
		s, groups := journalRangeFixture(t, n)
		certifyJournalRanges(t, s, groups)
		var r cost
		r.Groups = n
		if err := s.View(func(tx *Tx) error {
			g, err := tx.nativeGroups()
			if err != nil {
				return err
			}
			states, err := g.Groups(false)
			if err != nil {
				return err
			}
			for _, state := range states {
				r.HeadBytes += len(state.KeyFilterHead)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		before, held := s.NativeGroupStatistics(), s.WriterTime()
		if err := s.Update(func(tx *Tx) error {
			raw := tx.btx
			wrapped := &pendingScanObservedTx{Tx: raw, GroupTx: raw.(catalog.GroupTx), GroupMembershipTx: raw.(catalog.GroupMembershipTx), GroupSubsetScanner: raw.(catalog.GroupSubsetScanner), GroupWorkReporter: raw.(catalog.GroupWorkReporter)}
			tx.btx = wrapped
			rows := 0
			if err := tx.scanCommitted(bucketJournal, catalog.ScanOptions{Prefix: []byte(seqKey(groups[n/2].First))}, func(_, _ []byte) error { rows++; return nil }); err != nil {
				return err
			}
			if rows != 1 {
				return ErrIntegrity
			}
			for _, ids := range wrapped.selected {
				r.Selected = max(r.Selected, len(ids))
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		after := s.NativeGroupStatistics()
		r.NativeReads = after.Reads - before.Reads
		r.NativeWrites = after.Writes - before.Writes
		r.HeldNS = int64(s.WriterTime() - held)
		if r.Selected != 1 || r.NativeWrites != 0 {
			t.Fatal("journal range searched unrelated groups or wrote members", r)
		}
		costs = append(costs, r)
	}
	raw, _ := json.Marshal(costs)
	t.Log(string(raw))
	if costs[2].NativeReads > costs[0].NativeReads+1 {
		t.Fatal("native journal scan cost grew with retained groups", costs)
	}
}

// Exercise the production cursor path, not only an exact-key native scan.
// Setup is excluded from timing; certification and append cost are logged
// separately. Fixed slot capacity and event payload apply at every size.
func TestJournalRangePublicPagingAndAppendCost(t *testing.T) {
	for _, n := range []int{8, 64, 256} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s, groups := journalRangeSizedFixture(t, n, 64)
			started := time.Now()
			certifyJournalRanges(t, s, groups)
			certification := time.Since(started)
			// The last group stays open and uncertified. It must never disappear from
			// either the candidate set or the actual public response.
			before := s.NativeGroupStatistics()
			held := s.WriterTime()
			started = time.Now()
			if err := s.Update(func(tx *Tx) error {
				for range 32 {
					if _, err := tx.AppendEvent(contract.Event{Type: "test.control", Target: "demo-web", Data: json.RawMessage(`{}`)}); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			appendWall := time.Since(started)
			appendHeld := s.WriterTime() - held
			after := s.NativeGroupStatistics()
			t.Logf("groups=%d certification=%s append32_wall=%s append32_writer=%s native_reads=%d native_writes=%d", n, certification, appendWall, appendHeld, after.Reads-before.Reads, after.Writes-before.Writes)
			routing := s.keyFilters.Load()
			type response struct {
				Events            []contract.Event
				Last, Head, Floor uint64
				Error             string
			}
			read := func(after uint64, limit, scan int) response {
				ev, last, head, floor, err := s.ReadEventsContext(context.Background(), after, limit, scan, nil)
				r := response{Events: ev, Last: last, Head: head, Floor: floor}
				if err != nil {
					r.Error = err.Error()
				}
				return r
			}
			for _, cursor := range []uint64{groups[n-1].First - 1, groups[n-1].Last - 5, groups[n-1].Last + 32} {
				s.keyFilters.Store(nil)
				want := read(cursor, 50, 100)
				s.keyFilters.Store(routing)
				got := read(cursor, 50, 100)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("public cursor %d changed: got%+v want%+v", cursor, got, want)
				}
			}
			cursor := groups[n-2].Last - 3
			pages := 0
			for cursor < s.JournalHead() {
				s.keyFilters.Store(nil)
				want := read(cursor, 7, 11)
				s.keyFilters.Store(routing)
				got := read(cursor, 7, 11)
				if !reflect.DeepEqual(got, want) || got.Error != "" || got.Last <= cursor {
					t.Fatalf("paging lost progress/exactness: got%+v want%+v", got, want)
				}
				cursor = got.Last
				pages++
			}
			for _, enabled := range []bool{false, true} {
				if enabled {
					s.keyFilters.Store(routing)
				} else {
					s.keyFilters.Store(nil)
				}
				started = time.Now()
				readCalls := s.backendReads.Load()
				before = s.NativeGroupStatistics()
				for range 8 {
					r := read(groups[n-1].Last-12, 50, 100)
					if r.Error != "" || len(r.Events) != 44 {
						t.Fatalf("near-head/open lost events: %+v", r)
					}
				}
				after = s.NativeGroupStatistics()
				t.Logf("groups=%d routed=%v near_head8_wall=%s catalog_read_calls=%d native_writes=%d pages=%d", n, enabled, time.Since(started), s.backendReads.Load()-readCalls, after.Writes-before.Writes, pages)
				if after.Writes != before.Writes {
					t.Fatal("read path wrote native data")
				}
			}
			s.keyFilters.Store(routing)
		})
	}
}

func TestJournalRangeCertificationAtRealGroupVolume(t *testing.T) {
	s, groups := journalRangeSizedFixture(t, 1, 11000)
	before := s.NativeGroupStatistics()
	held := s.WriterTime()
	started := time.Now()
	p, err := s.PrepareJournalRange(context.Background(), groups[0].ID)
	if err != nil || p == nil || p.head.Count != 11000 {
		t.Fatal(p, err)
	}
	prepared := time.Since(started)
	mid := s.NativeGroupStatistics()
	if s.WriterTime() != held || mid.Writes != before.Writes {
		t.Fatal("preparation held writer or wrote")
	}
	started = time.Now()
	if err := s.PublishJournalRange(p, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	t.Logf("actual_keys=11000 prepare_wall=%s publish_wall=%s publish_writer=%s", prepared, time.Since(started), s.WriterTime()-held)
}

func TestJournalRangeWarmCacheCannotAuthorizeChangedHistoryOrUnknownGroup(t *testing.T) {
	s, groups := journalRangeFixture(t, 3)
	certifyJournalRanges(t, s, groups)
	query := func(key uint64) ([]byte, error) {
		var value []byte
		err := s.View(func(tx *Tx) error { value = tx.GetRaw(bucketJournal, seqKey(key)); return tx.err })
		return value, err
	}
	if value, err := query(groups[0].First); err != nil || len(value) == 0 {
		t.Fatal(err)
	}
	if stats := s.GroupKeyRoutingStatistics(); stats.JournalHeadEntries != 3 {
		t.Fatal("cache wasn't actually warmed", stats)
	}
	if err := s.Update(func(tx *Tx) error {
		if _, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_journalreadcache"}); err != nil {
			return err
		}
		// Unknown non-jg group: native discovery, not the logical registry, must
		// keep it in both point and range candidate sets.
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		if err := native.CreateGroup("unexpected_journal"); err != nil {
			return err
		}
		return native.PutGroup("unexpected_journal", bucketJournal, []byte(seqKey(999)), []byte("unknown journal value"))
	}); err != nil {
		t.Fatal(err)
	}
	if value, err := query(999); err != nil || string(value) != "unknown journal value" {
		t.Fatal("unknown native journal hidden", string(value), err)
	}
	// Old authentications may stay cached; none may authorize exclusion in the
	// new history. All three original groups plus the unknown one are candidates.
	if err := s.View(func(tx *Tx) error {
		plan, ok, err := tx.journalScanPlan(bucketJournal)
		if err != nil {
			return err
		}
		if !ok || len(plan) != 4 {
			t.Fatal(plan, ok)
		}
		for _, c := range plan {
			if c.head != nil {
				t.Fatal("discarded-history cache authorized exclusion", c.id)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func FuzzJournalRangeIntersection(f *testing.F) {
	f.Add(uint16(100), uint8(20), []byte{0}, []byte{}, false, false)
	f.Add(uint16(5), uint8(3), []byte{}, []byte{255}, true, true)
	f.Fuzz(func(t *testing.T, start uint16, width uint8, prefix, cursor []byte, reverse, exclusive bool) {
		if len(prefix) > 16 || len(cursor) > 16 {
			return
		}
		h := journalRangeHead{First: uint64(start) + 1, Last: uint64(start) + uint64(width) + 1}
		o := catalog.ScanOptions{Prefix: prefix, Start: cursor, Reverse: reverse, Exclusive: exclusive}
		exists := false
		for seq := h.First; seq <= h.Last; seq++ {
			key := []byte(seqKey(seq))
			if !bytes.HasPrefix(key, prefix) {
				continue
			}
			cmp := bytes.Compare(key, cursor)
			if cursor != nil && (!reverse && (cmp < 0 || exclusive && cmp == 0) || reverse && (cmp > 0 || exclusive && cmp == 0)) {
				continue
			}
			exists = true
			break
		}
		if exists && !h.intersects(o) {
			t.Fatal("false range exclusion", h, o)
		}
	})
}

func TestJournalRangeControlKeepsOtherRoutingAndCannotChangeLive(t *testing.T) {
	s, groups := journalRangeFixture(t, 3)
	certifyJournalRanges(t, s, groups)
	s.keyFilters.Store(nil) // construction-time control; no concurrent serving
	opts := GroupKeyRoutingOptions{DisableJournalRanges: true}
	if err := s.EnableGroupKeyRoutingWithOptions(opts); err != nil {
		t.Fatal(err)
	}
	if !s.GroupKeyRoutingEnabled() || s.JournalRangeRoutingEnabled() {
		t.Fatal("control disabled record routing or enabled journal optimization")
	}
	if err := s.EnableGroupKeyRoutingWithOptions(opts); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableGroupKeyRouting(); err == nil {
		t.Fatal("live experiment mutation accepted")
	}
	if err := s.View(func(tx *Tx) error {
		_, bounded, err := tx.journalScanPlan(bucketJournal)
		if bounded {
			t.Fatal("control still prunes")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	events, _, _, _, err := s.ReadEvents(0, 100, 100, nil)
	if err != nil || len(events) != 9 {
		t.Fatal(len(events), err)
	}
}
