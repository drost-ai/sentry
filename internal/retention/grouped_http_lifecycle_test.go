package retention_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// httpLifecycle drives sealed HTTP evidence groups through their whole life
// in controlled time: admission, sealed archive publication, raw and derived
// retirement,
// physical collection, and the end of the history horizon.
type httpLifecycle struct {
	t      *testing.T
	e      *env
	cfg    store.GroupRetention
	bodies map[string][]byte
	// holdArchive stops the archiver, so custody stays incomplete.
	holdArchive bool
}

func (f *httpLifecycle) bypassArchive(hold bool) { f.holdArchive = hold }

var errArchiveHeld = errors.New("archive publication held by the test")

func newHTTPLifecycle(t *testing.T) *httpLifecycle { return newHTTPLifecycleWith(t, 60, 120) }

// newHTTPLifecycleWith uses the given raw and derived periods in seconds.
func newHTTPLifecycleWith(t *testing.T, rawSeconds, derivedSeconds int64) *httpLifecycle {
	return newHTTPLifecycleSlots(t, rawSeconds, derivedSeconds, 128)
}

// newHTTPLifecycleSlots also chooses the number of native slots.
func newHTTPLifecycleSlots(t *testing.T, rawSeconds, derivedSeconds int64, slots int) *httpLifecycle {
	e := newEnv(t)
	f := &httpLifecycle{t: t, e: e, bodies: map[string][]byte{}}
	e.groupedHTTP = true
	e.journal = store.JournalLimits{RetainSeconds: 3600}
	e.reopen()
	f.cfg = store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256,
		BucketSeconds: 10, RawSeconds: rawSeconds, DerivedSeconds: derivedSeconds, JournalSeconds: 3600, HistorySeconds: 300, Slots: slots, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 8, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(f.cfg); err != nil {
		t.Fatal(err)
	}
	e.apply(e.spec(time.Duration(rawSeconds)*time.Second, time.Duration(derivedSeconds)*time.Second))
	return f
}

func (f *httpLifecycle) admit(n int) []string {
	f.t.Helper()
	var ids []string
	for range n {
		body := []byte(fmt.Sprintf("lifecycle body %d", len(f.bodies)))
		id := f.e.commitComposed(fmt.Sprintf("/api/items/%d", len(f.bodies)), body)
		f.bodies[id] = body
		ids = append(ids, id)
	}
	return ids
}

func (f *httpLifecycle) group(id string) *store.EvidenceGroup {
	f.t.Helper()
	var g *store.EvidenceGroup
	if err := f.e.st.View(func(tx *store.Tx) error {
		var err error
		g, err = tx.EvidenceGroupFor(id)
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return g
}

func (f *httpLifecycle) descriptor(group string) *store.EvidenceGroup {
	f.t.Helper()
	var g *store.EvidenceGroup
	if err := f.e.st.View(func(tx *store.Tx) error {
		var err error
		g, err = tx.EvidenceGroup(group)
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return g
}

// step runs every worker once: the archiver, ordinary retention, the group
// worker and nothing else.
func (f *httpLifecycle) step() {
	f.t.Helper()
	al, err := work.Acquire(f.e.st, archive.LeaseName, "archiver-lifecycle", 365*24*time.Hour)
	if err != nil {
		f.t.Fatal(err)
	}
	// A held archiver still seals membership; only publication is stopped,
	// so custody stays pending without anything being damaged.
	f.e.ar.Faults = &archive.Faults{BeforeCommit: func() error {
		if f.holdArchive {
			return errArchiveHeld
		}
		return nil
	}}
	for range 3 {
		if err := f.e.ar.Step(ctx, al); err != nil && !errors.Is(err, errArchiveHeld) {
			f.t.Fatal(err)
		}
	}
	f.e.run()
	gl, err := work.Acquire(f.e.st, "group-retention", "group-lifecycle", 365*24*time.Hour)
	if err != nil {
		f.t.Fatal(err)
	}
	for range 4 {
		if _, err := f.e.ret.GroupStep(ctx, gl, ""); err != nil && !errors.Is(err, store.ErrPayloadScopeBusy) && !errors.Is(err, store.ErrNativeCollectionRetry) {
			f.t.Fatalf("group step: %v", err)
		}
	}
}

// until steps the workers, advancing the clock a little each time, until cond
// holds.
func (f *httpLifecycle) until(what string, cond func() bool) {
	f.t.Helper()
	for range 60 {
		if cond() {
			return
		}
		f.step()
		f.e.advance(time.Second)
	}
	if !cond() {
		f.t.Fatalf("did not reach: %s", what)
	}
}

func (f *httpLifecycle) settle() {
	f.t.Helper()
	if _, err := f.e.st.Settle(f.e.binding, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: f.e.epoch, SettledThrough: f.e.seq, RestoreIncarnation: f.e.st.Incarnation(), IdempotencyKey: fmt.Sprintf("lifecycle-settle-%d", f.e.seq)}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *httpLifecycle) usage() store.GroupProtectionStatus {
	f.t.Helper()
	var u store.GroupProtectionStatus
	if err := f.e.st.View(func(tx *store.Tx) error {
		var err error
		u, _, err = tx.GroupProtectionUsage()
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return u
}

func (f *httpLifecycle) protect(id, owner string, raw bool) {
	f.t.Helper()
	if err := f.e.st.Update(func(tx *store.Tx) error { return tx.ProtectGroupEvidence(id, "hold", owner, raw) }); err != nil {
		f.t.Fatalf("protect %s for %s: %v", id, owner, err)
	}
}

func (f *httpLifecycle) release(id, owner string) {
	f.t.Helper()
	if err := f.e.st.Update(func(tx *store.Tx) error { return tx.ReleaseProtectedEvidence(id, "hold", owner) }); err != nil {
		f.t.Fatalf("release %s for %s: %v", id, owner, err)
	}
}

// state reports what a reader gets for an exchange.
func (f *httpLifecycle) state(id string) (observation, rawReadable bool, tombstone *store.Tombstone) {
	f.t.Helper()
	_, found, err := f.e.st.Observation(id)
	if err != nil {
		f.t.Fatal(err)
	}
	if r, err := f.e.st.OpenBody(id, contract.PartRequestBody); err == nil {
		got, readErr := io.ReadAll(r)
		r.Close()
		if readErr != nil || !bytes.Equal(got, f.bodies[id]) {
			f.t.Fatalf("body of %s changed: %q %v", id, got, readErr)
		}
		rawReadable = true
	}
	if err := f.e.st.View(func(tx *store.Tx) error {
		var err error
		tombstone, err = tx.RecordTombstone(id)
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return found, rawReadable, tombstone
}

func (f *httpLifecycle) events(eventType string) []contract.Event {
	f.t.Helper()
	events, _, _, _, err := f.e.st.ReadEvents(0, 1<<20, 1<<20, func(ev *contract.Event) bool { return ev.Type == eventType })
	if err != nil {
		f.t.Fatal(err)
	}
	return events
}

// The whole life of a sealed HTTP group, gate by gate. Raw retirement waits
// for the raw period and for complete archive custody; derived retirement
// waits for the derived period, for every member's expiry announcement and
// for the producer's settlement. Members answer as ordinary expired evidence
// at each stage. No sensor retirement event is appended, and the group's
// summary and tombstones go at the history horizon.
func TestSealedHTTPGroupLifecycleGateByGate(t *testing.T) {
	f := newHTTPLifecycle(t)
	ids := f.admit(5)
	g := f.group(ids[0])
	if g == nil || g.Kind != store.GroupKindHTTP || !g.SealedCustody() || g.Count != 5 {
		t.Fatalf("fixture: five members of one sealed HTTP group: %+v", g)
	}
	deferred := func() string {
		t.Helper()
		var out store.GroupRetirement
		if err := f.e.st.Update(func(tx *store.Tx) error {
			var err error
			out, err = tx.RetireEvidenceGroupForPolicy(g.ID, 60, 120, func(*store.Tx) error { return nil })
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out.Deferred
	}
	// Open membership: nothing can retire.
	if got := deferred(); got != "membership_open" {
		t.Fatalf("an open group: %q", got)
	}
	// Past the bucket the group seals; the raw period then runs from there.
	// The archiver is held back, so custody stays incomplete for now.
	f.bypassArchive(true)
	f.e.advance(11 * time.Second)
	f.until("the group to seal", func() bool { d := f.descriptor(g.ID); return d != nil && d.SealedAt != nil })
	if got := deferred(); got != "raw_period" {
		t.Fatalf("a sealed group inside its raw period: %q", got)
	}
	// Past the raw period with custody incomplete: still held, by custody.
	f.e.advance(61 * time.Second)
	if got := deferred(); got != "pending_custody" {
		t.Fatalf("past the raw period without archive custody: %q", got)
	}
	for _, id := range ids {
		if observation, raw, tomb := f.state(id); !observation || !raw || tomb != nil {
			t.Fatalf("before raw retirement %s: observation %v raw %v tombstone %+v", id, observation, raw, tomb)
		}
	}
	f.bypassArchive(false)
	f.until("raw retirement", func() bool { d := f.descriptor(g.ID); return d != nil && d.RawRetiredAt != nil })
	f.until("every member's expiry announcement", func() bool { return f.descriptor(g.ID).RawExpiryEvents == 5 })
	for _, id := range ids {
		observation, raw, tomb := f.state(id)
		if !observation || raw || tomb == nil || tomb.RawExpiredAt == nil || tomb.DerivedExpiredAt != nil {
			t.Fatalf("after raw retirement %s: observation %v raw %v tombstone %+v", id, observation, raw, tomb)
		}
	}
	expired := 0
	for _, ev := range f.events(contract.EventCustodyChanged) {
		if bytes.Contains(ev.Data, []byte(`"transition":"expired"`)) {
			expired++
		}
	}
	if expired != 5 {
		t.Fatalf("%d expiry announcements for five members", expired)
	}
	// Past the derived period with the producer unsettled: held by settlement.
	f.e.advance(61 * time.Second)
	for range 3 {
		f.step()
	}
	if d := f.descriptor(g.ID); d.DerivedRetiredAt != nil {
		t.Fatal("derived data retired before the producer settled")
	}
	if got := deferred(); got != "unsettled_source" {
		t.Fatalf("past the derived period before settlement: %q", got)
	}
	f.settle()
	f.until("derived retirement and collection", func() bool {
		d := f.descriptor(g.ID)
		return d != nil && d.DerivedRetiredAt != nil && d.RawCollected && d.DerivedCollected
	})
	for _, id := range ids {
		observation, raw, tomb := f.state(id)
		if observation || raw || tomb == nil || tomb.DerivedExpiredAt == nil || tomb.Target != f.e.binding.Target || tomb.Kind != contract.KindHTTPTransaction {
			t.Fatalf("after derived retirement %s: observation %v raw %v tombstone %+v", id, observation, raw, tomb)
		}
	}
	// An identity that never existed has no tombstone, and no retirement
	// event of the sensor kind was appended for the group.
	if _, _, tomb := f.state("ev1_" + "00000000000000000000000000000000"); tomb != nil {
		t.Fatalf("an unknown identity has a tombstone: %+v", tomb)
	}
	if n := len(f.events(contract.EventSensorGroupRetired)); n != 0 {
		t.Fatalf("%d sensor retirement events for an HTTP group", n)
	}
	if d := f.descriptor(g.ID); d.LastEvent != 0 {
		t.Fatalf("the group names a last event %d although none was appended", d.LastEvent)
	}
	// The summary and the tombstones last for the history horizon, then go,
	// and with them the "expired" answer, as when an ordinary tombstone's
	// lookup horizon ends.
	f.e.advance(time.Duration(f.cfg.HistorySeconds-30) * time.Second)
	for range 3 {
		f.step()
	}
	if d := f.descriptor(g.ID); d == nil || d.TombstonesRetiredAt != nil {
		t.Fatalf("the summary or tombstones went before the history horizon: %+v", d)
	}
	f.e.advance(time.Minute)
	// A sealed group's summary also waits until the archive has deleted the
	// group's segments and forgotten their references (the archive's own
	// resource retirement, which this fixture does not run). That step is
	// applied directly here, as the archive applies it after deleting each
	// segment object.
	segments := f.descriptor(g.ID).Segments
	if err := f.e.st.Update(func(tx *store.Tx) error {
		for segment := range segments {
			if err := tx.ForgetGroupSegmentReferences(segment); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if d := f.descriptor(g.ID); d != nil && t.Failed() {
			t.Logf("group at failure: tombstones retired %v collected %v, raw collected %v, derived collected %v, derived retired %v, segments %v, last event %d, now %v",
				d.TombstonesRetiredAt, d.TombstonesCollected, d.RawCollected, d.DerivedCollected, d.DerivedRetiredAt, d.Segments, d.LastEvent, f.e.now())
		}
	}()
	f.until("the end of the group's history", func() bool { return f.descriptor(g.ID) == nil })
	for _, id := range ids {
		if observation, raw, tomb := f.state(id); observation || raw || tomb != nil {
			t.Fatalf("after the history horizon %s: observation %v raw %v tombstone %+v", id, observation, raw, tomb)
		}
	}
}

// Protection of grouped HTTP exchanges, owner by owner. A protected exchange
// survives its group's retirement and collection as an ordinary record with
// everything a reader needs. One owner's release leaves another owner's
// protection intact; when only a metadata owner remains the raw bytes may go
// and the projection stays; the last release hands the record to ordinary
// retention, which actually reclaims it. The protection budget is charged
// once per record and refunded once, never twice.
func TestProtectedHTTPExchangeOwnersAndReclamation(t *testing.T) {
	f := newHTTPLifecycle(t)
	ids := f.admit(4)
	both, rawOnly, plain := ids[0], ids[1], ids[2:]
	g := f.group(ids[0])
	f.protect(both, "a", true)
	f.protect(both, "b", false)
	f.protect(rawOnly, "c", true)
	charged := f.usage()
	if charged.Records != 2 || charged.ReservedBytes <= 0 {
		t.Fatalf("two protected records must be charged once each: %+v", charged)
	}
	f.e.advance(11 * time.Second)
	f.until("the group to seal", func() bool { d := f.descriptor(g.ID); return d != nil && d.SealedAt != nil })
	f.e.advance(61 * time.Second)
	f.until("raw retirement", func() bool { d := f.descriptor(g.ID); return d != nil && d.RawRetiredAt != nil })
	f.e.advance(2 * time.Minute)
	f.settle()
	f.until("derived retirement and collection", func() bool {
		d := f.descriptor(g.ID)
		return d != nil && d.DerivedRetiredAt != nil && d.RawCollected && d.DerivedCollected
	})
	for _, id := range plain {
		if observation, raw, tomb := f.state(id); observation || raw || tomb == nil || tomb.DerivedExpiredAt == nil {
			t.Fatalf("unprotected %s after its group went: observation %v raw %v tombstone %+v", id, observation, raw, tomb)
		}
	}
	ordinary := func(id string) {
		t.Helper()
		if err := f.e.st.View(func(tx *store.Tx) error {
			if g, err := tx.EvidenceGroupFor(id); err != nil || g != nil {
				t.Fatalf("%s is still a group member after its group was collected: %+v %v", id, g, err)
			}
			blobs, err := tx.BlobRowGroups(id)
			if err != nil {
				return err
			}
			for part, where := range blobs {
				if where != [3]string{} {
					t.Fatalf("%s: blob rows of %s still name a group: %q", id, part, where)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{both, rawOnly} {
		if observation, raw, tomb := f.state(id); !observation || !raw || tomb != nil {
			t.Fatalf("protected %s after its group was collected: observation %v raw %v tombstone %+v", id, observation, raw, tomb)
		}
		ordinary(id)
	}
	if got := f.usage(); got != charged {
		t.Fatalf("the budget changed while both records were protected: %+v, was %+v", got, charged)
	}
	settleSteps := func() {
		for range 6 {
			f.step()
			f.e.advance(time.Second)
		}
	}
	// One of two owners leaves: the record stays protected by the other, a
	// metadata owner, so its projection stays and its raw bytes may go.
	f.release(both, "a")
	settleSteps()
	if observation, _, _ := f.state(both); !observation {
		t.Fatal("releasing one owner removed a record another owner still protects")
	}
	if got := f.usage(); got.Records != 2 {
		t.Fatalf("the budget was refunded while an owner remains: %+v", got)
	}
	if observation, raw, _ := f.state(rawOnly); !observation || !raw {
		t.Fatal("another record's protection changed")
	}
	// Releasing an owner that is not one changes nothing.
	f.release(both, "a")
	f.release(both, "never-an-owner")
	if got := f.usage(); got.Records != 2 {
		t.Fatalf("a repeated release refunded the budget: %+v", got)
	}
	// The last owner leaves: refunded once, and the record is reclaimed.
	f.release(both, "b")
	if got := f.usage(); got.Records != 1 || got.ReservedBytes <= 0 || got.ReservedBytes >= charged.ReservedBytes {
		t.Fatalf("after the last release of one record: %+v (was %+v)", got, charged)
	}
	f.release(both, "b")
	if got := f.usage(); got.Records != 1 {
		t.Fatalf("a second final release refunded again: %+v", got)
	}
	reclaimed := func(id string) bool {
		observation, raw, tomb := f.state(id)
		return !observation && !raw && tomb != nil && tomb.DerivedExpiredAt != nil
	}
	// Ordinary retention plans in passes a minute apart.
	reclaim := func(what, id string) {
		t.Helper()
		for range 12 {
			if reclaimed(id) {
				return
			}
			f.e.advance(2 * time.Minute)
			f.step()
		}
		observation, raw, tomb := f.state(id)
		rawIntent, _ := f.e.ret.GetIntent(retention.KindRaw, id)
		derivedIntent, _ := f.e.ret.GetIntent(retention.KindDerived, id)
		var markers []string
		_ = f.e.st.View(func(tx *store.Tx) error {
			needs, err := tx.GroupNeedsMetadata(id)
			pending, perr := tx.PendingConsumer(id)
			c, cerr := archive.GetCustody(tx, id)
			markers = append(markers, fmt.Sprintf("needs metadata %v (%v), consumer pending %v (%v), custody %+v (%v)", needs, err, pending, perr, c, cerr))
			_, _, obsErr := tx.Observation(id)
			markers = append(markers, fmt.Sprintf("observation read error %v", obsErr))
			if item, _ := work.Get(tx, retention.Queue, "t:"+f.e.binding.Target); item != nil {
				markers = append(markers, fmt.Sprintf("retention work item %+v", *item))
			}
			for _, bucket := range []string{"retention_deferred", "retention_frontier"} {
				_ = tx.ForEach(bucket, "", "", func(k string, v []byte) error {
					markers = append(markers, fmt.Sprintf("%s %q=%q", bucket, k, v))
					return nil
				})
			}
			return nil
		})
		probe := f.e.st.Update(func(tx *store.Tx) error {
			if err := archive.DeleteCustody(tx, id); err != nil {
				return fmt.Errorf("custody deletion: %w", err)
			}
			if err := tx.ExpireDerived(id, "probe"); err != nil {
				return fmt.Errorf("direct derived expiry: %w", err)
			}
			return errors.New("direct derived expiry succeeded (rolled back)")
		})
		t.Fatalf("did not reach: %s (%v; observation %v, raw %v, tombstone %+v; raw intent %+v; derived intent %+v; planner state %v)", what, probe, observation, raw, tomb, rawIntent, derivedIntent, markers)
	}
	reclaim("reclamation of the released record", both)
	if observation, raw, _ := f.state(rawOnly); !observation || !raw {
		t.Fatal("reclaiming one record touched another protected record")
	}
	f.release(rawOnly, "c")
	if got := f.usage(); got.Records != 0 || got.ReservedBytes != 0 {
		t.Fatalf("the budget is not empty after every release: %+v", got)
	}
	reclaim("reclamation of the last protected record", rawOnly)
	if got := f.usage(); got.Records != 0 || got.ReservedBytes != 0 {
		t.Fatalf("the budget after reclamation: %+v", got)
	}
}

// An incident, an action or an assessment that cites ordinary HTTP evidence
// does not keep that evidence: it expires as usual and only its provenance
// (the terminal record row) stays while the reference lasts. A grouped
// exchange gets exactly that: no protected copy, no charge to the protection
// budget, and a provenance row written when its group's derived data goes.
// A hold, by contrast, keeps the evidence itself.
func TestCitedGroupedHTTPEvidenceKeepsProvenanceOnly(t *testing.T) {
	f := newHTTPLifecycle(t)
	ids := f.admit(4)
	cited, citedTwice, held, plain := ids[0], ids[1], ids[2], ids[3]
	g := f.group(ids[0])
	if err := f.e.st.Update(func(tx *store.Tx) error {
		if err := tx.ProtectEvidence("action", "ac_provenance", f.e.binding.Target, []string{cited, citedTwice}); err != nil {
			return err
		}
		if err := tx.ProtectEvidence("assessment", "as_provenance", f.e.binding.Target, []string{citedTwice}); err != nil {
			return err
		}
		return tx.ProtectGroupEvidence(citedTwice, "incident", "in_provenance", false)
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.usage(); got.Records != 0 || got.ReservedBytes != 0 {
		t.Fatalf("citations charged the protection budget: %+v", got)
	}
	f.protect(held, "h", true)
	if got := f.usage(); got.Records != 1 {
		t.Fatalf("a hold must be charged: %+v", got)
	}
	f.e.advance(11 * time.Second)
	f.until("the group to seal", func() bool { d := f.descriptor(g.ID); return d != nil && d.SealedAt != nil })
	f.e.advance(61 * time.Second)
	f.until("raw retirement", func() bool { d := f.descriptor(g.ID); return d != nil && d.RawRetiredAt != nil })
	f.e.advance(2 * time.Minute)
	f.settle()
	f.until("derived retirement and collection", func() bool {
		d := f.descriptor(g.ID)
		return d != nil && d.DerivedRetiredAt != nil && d.RawCollected && d.DerivedCollected
	})
	for _, id := range []string{cited, citedTwice, plain} {
		if observation, raw, tomb := f.state(id); observation || raw || tomb == nil || tomb.DerivedExpiredAt == nil {
			t.Fatalf("%s must be expired like ordinary cited evidence: observation %v raw %v tombstone %+v", id, observation, raw, tomb)
		}
	}
	if observation, raw, tomb := f.state(held); !observation || !raw || tomb != nil {
		t.Fatalf("the held exchange: observation %v raw %v tombstone %+v", observation, raw, tomb)
	}
	if err := f.e.st.View(func(tx *store.Tx) error {
		for id, want := range map[string]bool{cited: true, citedTwice: true, plain: false} {
			rec, err := tx.MetadataRecord(id)
			if err != nil {
				return err
			}
			if rec.Found != want {
				t.Fatalf("%s: an ordinary provenance row exists = %v, want %v", id, rec.Found, want)
			}
			if want && (rec.RawExpiredAt == nil || rec.DerivedExpiredAt == nil || rec.Target != f.e.binding.Target || rec.Kind != contract.KindHTTPTransaction) {
				t.Fatalf("%s: provenance row %+v", id, rec)
			}
			if referenced, err := tx.MetadataReferenced(id); err != nil || referenced != want {
				t.Fatalf("%s: metadata referenced %v (%v), want %v", id, referenced, err, want)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// A later change of an owner whose cited evidence has expired still
	// works: the reference is to provenance, not to live evidence.
	if err := f.e.st.Update(func(tx *store.Tx) error {
		return tx.ProtectEvidence("action", "ac_provenance", f.e.binding.Target, []string{cited, citedTwice, plain})
	}); err != nil {
		t.Fatalf("re-recording an owner's references after its evidence expired: %v", err)
	}
	if got := f.usage(); got.Records != 1 {
		t.Fatalf("the budget changed through citations: %+v", got)
	}
}

// The shape the reference workload has: far more members than one
// announcement step covers, and equal raw and derived periods, so both
// become due together. Every member is announced exactly once across the
// resumable steps, and the group then retires and is collected.
func TestSealedHTTPGroupWithManyMembersAndEqualPeriods(t *testing.T) {
	f := newHTTPLifecycleWith(t, 60, 60)
	const members = 900
	ids := f.admit(members)
	g := f.group(ids[0])
	if g == nil || g.Count != members {
		t.Fatalf("fixture: one group of %d members: %+v", members, g)
	}
	f.e.advance(11 * time.Second)
	f.until("the group to seal", func() bool { d := f.descriptor(g.ID); return d != nil && d.SealedAt != nil })
	f.e.advance(61 * time.Second)
	f.settle()
	f.until("retirement and collection", func() bool {
		d := f.descriptor(g.ID)
		return d != nil && d.DerivedRetiredAt != nil && d.RawCollected && d.DerivedCollected
	})
	if d := f.descriptor(g.ID); d.RawExpiryEvents != members {
		t.Fatalf("announced through ordinal %d of %d", d.RawExpiryEvents, members)
	}
	announced := map[string]int{}
	for _, ev := range f.events(contract.EventCustodyChanged) {
		if bytes.Contains(ev.Data, []byte(`"transition":"expired"`)) {
			announced[ev.Subject.ID]++
		}
	}
	if len(announced) != members {
		t.Fatalf("%d members announced, want %d", len(announced), members)
	}
	for id, n := range announced {
		if n != 1 {
			t.Fatalf("%s announced %d times", id, n)
		}
	}
	for _, id := range []string{ids[0], ids[600], ids[members-1]} {
		if observation, raw, tomb := f.state(id); observation || raw || tomb == nil || tomb.DerivedExpiredAt == nil {
			t.Fatalf("%s after retirement: observation %v raw %v tombstone %+v", id, observation, raw, tomb)
		}
	}
}
