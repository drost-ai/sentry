package lifecyclecohort

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/pgtest"
)

var testContext = context.Background()

const sourceBucket = "test_cohort_individual_sources"
const guardBucket = "test_cohort_current_guards"

type dbFixture struct {
	db       catalog.Backend
	server   *pgtest.Server
	database *pgtest.Database
}

func database(t *testing.T, kind string) dbFixture {
	t.Helper()
	if kind == "bbolt" {
		b, err := boltcat.Open(filepath.Join(t.TempDir(), "catalog.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { b.Close() })
		return dbFixture{db: b}
	}
	srv := pgtest.Shared(t)
	db := srv.NewDatabase(t)
	if _, err := pgcat.Migrate(testContext, pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "cohort_test", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
		t.Fatal(err)
	}
	b, err := pgcat.Open(testContext, pgcat.Options{DSN: db.RuntimeDSN, Schema: "cohort_test", Owner: t.Name(), AllowInsecureLocal: true, ExperimentalWriterLanes: 3})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return dbFixture{db: b, server: srv, database: db}
}
func both(t *testing.T, fn func(*testing.T, dbFixture)) {
	for _, kind := range []string{"bbolt", "postgresql"} {
		t.Run(kind, func(t *testing.T) { fn(t, database(t, kind)) })
	}
}

type sourceRow struct {
	Source Source
	Member Member
}

// These stand in for the current application's guards, not previously cached
// eligibility. An absent guard is an error, never permission to retire.
type currentGuard struct {
	Protected, Unread, CustodyPending bool
	Settled, AllHorizons              bool
}

func ready() currentGuard { return currentGuard{Settled: true, AllHorizons: true} }
func seed(t *testing.T, db catalog.Backend, s Source, ms []Member) {
	t.Helper()
	if err := db.Update(testContext, func(tx catalog.Tx) error {
		for _, m := range ms {
			id := s.identity(m.Sequence).EvidenceID()
			if err := putJSON(tx, sourceBucket, id, sourceRow{Source: s, Member: m}); err != nil {
				return err
			}
			if err := putJSON(tx, guardBucket, id, ready()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
func claimSource(tx catalog.Tx, s Source, ms []Member) error {
	for _, m := range ms {
		id := s.identity(m.Sequence).EvidenceID()
		var old sourceRow
		ok, err := getJSON(tx, sourceBucket, id, &old)
		if err != nil {
			return err
		}
		if !ok || old.Source != s || !reflect.DeepEqual(old.Member, m) {
			return ErrConflict
		}
	}
	for _, m := range ms {
		if err := tx.Delete(sourceBucket, []byte(s.identity(m.Sequence).EvidenceID())); err != nil {
			return err
		}
	}
	return nil
}
func currentDecisions(tx catalog.Tx, s Source, ms []Member) ([]bool, error) {
	keys := make([]string, len(ms))
	for i, m := range ms {
		keys[i] = s.identity(m.Sequence).EvidenceID()
	}
	rows, err := getMany(tx, guardBucket, keys)
	if err != nil {
		return nil, err
	}
	out := make([]bool, len(ms))
	for i, k := range keys {
		var g currentGuard
		if json.Unmarshal(rows[k], &g) != nil {
			return nil, ErrInvalid
		}
		out[i] = !g.Protected && !g.Unread && !g.CustodyPending && g.Settled && g.AllHorizons
	}
	return out, nil
}
func setGuard(t *testing.T, db catalog.Backend, s Source, seq uint64, g currentGuard) {
	t.Helper()
	if err := db.Update(testContext, func(tx catalog.Tx) error { return putJSON(tx, guardBucket, s.identity(seq).EvidenceID(), g) }); err != nil {
		t.Fatal(err)
	}
}
func repository(t *testing.T, db catalog.Backend) *Repository {
	t.Helper()
	r, err := Initialize(testContext, db, sampleSource().Installation, "first-history")
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func members(n int) []Member {
	out := make([]Member, n)
	for i := range out {
		out[i] = sampleMember(uint64(i*3 + 1))
	}
	return out
}

func TestPublicationRetirementAndSparseExceptions(t *testing.T) {
	both(t, func(t *testing.T, f dbFixture) {
		s := sampleSource()
		ms := members(8)
		seed(t, f.db, s, ms)
		r := repository(t, f.db)
		id, err := r.Publish(testContext, s, ms, claimSource)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := r.Publish(testContext, s, ms, claimSource); err != nil || again != id {
			t.Fatal("lost publication response did not replay", err)
		}
		for _, m := range ms {
			got, err := r.Read(testContext, s.identity(m.Sequence))
			if err != nil || !reflect.DeepEqual(got, m) {
				t.Fatal("published facts changed", err)
			}
		}
		guards := []currentGuard{ready(), ready(), ready(), ready(), ready()}
		guards[0].Protected = true
		guards[1].Unread = true
		guards[2].CustodyPending = true
		guards[3].Settled = false
		guards[4].AllHorizons = false
		for i, g := range guards {
			setGuard(t, f.db, s, ms[i].Sequence, g)
		}
		result, err := r.Retire(testContext, id, currentDecisions)
		if err != nil || result.Retired != 3 || result.Retained != 5 || !result.Complete {
			t.Fatalf("retirement %+v %v", result, err)
		}
		for i, m := range ms {
			got, err := r.Read(testContext, s.identity(m.Sequence))
			if i >= 5 {
				if !errors.Is(err, ErrUnavailable) {
					t.Fatal("eligible member remains", err)
				}
				continue
			}
			if err != nil || !reflect.DeepEqual(got, m) {
				t.Fatal("retained exception changed", err)
			}
			for phase, outID := range map[string]string{"raw": m.RawID, "derived": m.DerivedID} {
				b, err := r.ReadOutcome(testContext, s.identity(m.Sequence), phase, outID)
				if err != nil {
					t.Fatal(err)
				}
				want := m.RawOutcome
				if phase == "derived" {
					want = m.DerivedOutcome
				}
				if !bytes.Equal(b, want) {
					t.Fatal("outcome changed")
				}
			}
			if err := r.Check(testContext, s.identity(m.Sequence)); err != nil {
				t.Fatal(err)
			}
			setGuard(t, f.db, s, m.Sequence, ready())
			var loc location
			if err := f.db.View(testContext, func(tx catalog.Tx) error {
				_, err := getJSON(tx, locationBucket, s.identity(m.Sequence).EvidenceID(), &loc)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			ref := Reference{CohortID: loc.CohortID, Slot: 0, Identity: s.identity(m.Sequence)}
			done, err := r.RetireException(testContext, ref, currentDecisions)
			if err != nil || !done.Complete || done.Retired != 1 {
				t.Fatal("exception did not retire", done, err)
			}
			if replay, err := r.RetireException(testContext, ref, currentDecisions); err != nil || replay != done {
				t.Fatal("exception response did not replay", replay, err)
			}
			wrong := ref
			wrong.Identity.Sequence++
			if _, err := r.RetireException(testContext, wrong, currentDecisions); !errors.Is(err, ErrReference) {
				t.Fatal("cross-member retirement result accepted", err)
			}
		}
		if replay, err := r.Retire(testContext, id, currentDecisions); err != nil || replay != result {
			t.Fatal("historical result changed", replay, err)
		}
		if _, err := r.Publish(testContext, s, ms, claimSource); !errors.Is(err, ErrConflict) {
			t.Fatal("same cohort resurrected", err)
		}
		if _, err := r.Publish(testContext, s, ms[:2], claimSource); !errors.Is(err, ErrConflict) {
			t.Fatal("consumed source resurrected under another cohort", err)
		}
	})
}

func TestIncarnationAndCurrentSourceAreRechecked(t *testing.T) {
	both(t, func(t *testing.T, f dbFixture) {
		s := sampleSource()
		ms := members(3)
		seed(t, f.db, s, ms)
		old := repository(t, f.db)
		changed := ms[0]
		changed.Record = []byte("changed after preparation")
		if err := f.db.Update(testContext, func(tx catalog.Tx) error {
			return putJSON(tx, sourceBucket, s.identity(changed.Sequence).EvidenceID(), sourceRow{Source: s, Member: changed})
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := old.Publish(testContext, s, ms, claimSource); !errors.Is(err, ErrConflict) {
			t.Fatal("stale preparation accepted", err)
		}
		ms[0] = changed
		id, err := old.Publish(testContext, s, ms, claimSource)
		if err != nil {
			t.Fatal(err)
		}
		current, err := old.Reincarnate(testContext)
		if err != nil || current.History() == old.History() {
			t.Fatal("history did not change", err)
		}
		if _, err := old.Read(testContext, s.identity(ms[0].Sequence)); !errors.Is(err, ErrHistory) {
			t.Fatal("stale reader accepted", err)
		}
		if got, err := old.Retire(testContext, id, currentDecisions); !errors.Is(err, ErrHistory) || got != (Result{}) {
			t.Fatal("stale retirement accepted", got, err)
		}
		if _, err := current.Read(testContext, s.identity(ms[0].Sequence)); err != nil {
			t.Fatal(err)
		}
		next, err := current.Reincarnate(testContext)
		if err != nil || next.History() == current.History() || next.History() == old.History() {
			t.Fatal("restore reused history", err)
		}
	})
}

var injected = errors.New("injected after a catalog mutation")

type faultBackend struct {
	catalog.Backend
	failAt        int
	retry         bool
	afterRollback func()
}
type faultTx struct {
	catalog.Tx
	failAt, n int
}

func (t *faultTx) after(err error) error {
	if err != nil {
		return err
	}
	t.n++
	if t.n == t.failAt {
		return injected
	}
	return nil
}
func (t *faultTx) Put(b string, k, v []byte) error { return t.after(t.Tx.Put(b, k, v)) }
func (t *faultTx) Delete(b string, k []byte) error { return t.after(t.Tx.Delete(b, k)) }
func (t *faultTx) WriteBatch(b catalog.Batch) error {
	for i, bucket := range b.DeleteBuckets {
		if err := t.Delete(bucket, b.DeleteKeys[i]); err != nil {
			return err
		}
	}
	for i, bucket := range b.PutBuckets {
		if err := t.Put(bucket, b.PutKeys[i], b.PutValues[i]); err != nil {
			return err
		}
	}
	return nil
}
func (b *faultBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	err := b.Backend.Update(ctx, func(tx catalog.Tx) error { return fn(&faultTx{Tx: tx, failAt: b.failAt}) })
	if !errors.Is(err, injected) || !b.retry {
		return err
	}
	if b.afterRollback != nil {
		b.afterRollback()
	}
	return b.Backend.Update(ctx, fn)
}
func TestPartialPublicationAndRetirementRollBack(t *testing.T) {
	both(t, func(t *testing.T, f dbFixture) {
		s := sampleSource()
		ms := members(4)
		seed(t, f.db, s, ms)
		r := repository(t, f.db)
		broken := *r
		broken.db = &faultBackend{Backend: f.db, failAt: 5}
		if id, err := broken.Publish(testContext, s, ms, claimSource); !errors.Is(err, injected) || id != "" {
			t.Fatal("partial publication reported success", id, err)
		}
		for _, m := range ms {
			if _, err := r.Read(testContext, s.identity(m.Sequence)); !errors.Is(err, ErrUnavailable) {
				t.Fatal("partial locator escaped", err)
			}
		}
		id, err := r.Publish(testContext, s, ms, claimSource)
		if err != nil {
			t.Fatal("source claim did not roll back", err)
		}
		g := ready()
		g.Protected = true
		setGuard(t, f.db, s, ms[0].Sequence, g)
		broken.db = &faultBackend{Backend: f.db, failAt: 4}
		if result, err := broken.Retire(testContext, id, currentDecisions); !errors.Is(err, injected) || result != (Result{}) {
			t.Fatal("uncommitted counts escaped", result, err)
		}
		for _, m := range ms {
			got, err := r.Read(testContext, s.identity(m.Sequence))
			if err != nil || !reflect.DeepEqual(got, m) {
				t.Fatal("failed retirement lost facts", err)
			}
		}
		retrying := *r
		calls := 0
		retrying.db = &faultBackend{Backend: f.db, failAt: 4, retry: true, afterRollback: func() {
			for i := 1; i < 3; i++ {
				setGuard(t, f.db, s, ms[i].Sequence, g)
			}
		}}
		result, err := retrying.Retire(testContext, id, func(tx catalog.Tx, s Source, ms []Member) ([]bool, error) {
			calls++
			return currentDecisions(tx, s, ms)
		})
		if err != nil || calls != 2 || result.Retired != 1 || result.Retained != 3 {
			t.Fatal("retry reused decisions or counts", calls, result, err)
		}
		for _, m := range ms[:3] {
			if err := r.Check(testContext, s.identity(m.Sequence)); err != nil {
				t.Fatal("newly protected exception lost", err)
			}
		}
	})
}

func TestAllRetainedAndMissingGuardFailClosed(t *testing.T) {
	both(t, func(t *testing.T, f dbFixture) {
		s := sampleSource()
		ms := members(3)
		seed(t, f.db, s, ms)
		r := repository(t, f.db)
		id, err := r.Publish(testContext, s, ms, claimSource)
		if err != nil {
			t.Fatal(err)
		}
		held := ready()
		held.Protected = true
		for _, m := range ms {
			setGuard(t, f.db, s, m.Sequence, held)
		}
		result, err := r.Retire(testContext, id, currentDecisions)
		if err != nil || result.Complete || result.Retired != 0 || result.Retained != 3 {
			t.Fatal("all-held cohort changed", result, err)
		}
		if err := f.db.Update(testContext, func(tx catalog.Tx) error {
			return tx.Delete(guardBucket, []byte(s.identity(ms[1].Sequence).EvidenceID()))
		}); err != nil {
			t.Fatal(err)
		}
		if result, err := r.Retire(testContext, id, currentDecisions); !errors.Is(err, ErrInvalid) || result != (Result{}) {
			t.Fatal("missing guard authorized retirement", result, err)
		}
		for _, m := range ms {
			if err := r.Check(testContext, s.identity(m.Sequence)); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestReadRejectsNonSingleExceptionFrame(t *testing.T) {
	both(t, func(t *testing.T, f dbFixture) {
		s := sampleSource()
		ms := members(3)
		seed(t, f.db, s, ms)
		r := repository(t, f.db)
		id, frame, _, err := Encode(s, ms)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := r.Publish(testContext, s, ms, claimSource); err != nil || got != id {
			t.Fatal(err)
		}
		g := ready()
		g.Protected = true
		setGuard(t, f.db, s, ms[0].Sequence, g)
		if _, err := r.Retire(testContext, id, currentDecisions); err != nil {
			t.Fatal(err)
		}
		key := s.identity(ms[0].Sequence).EvidenceID()
		if err := f.db.Update(testContext, func(tx catalog.Tx) error {
			if err := tx.Put(exceptionBucket, []byte(key), frame); err != nil {
				return err
			}
			return putJSON(tx, locationBucket, key, location{Kind: "exception", CohortID: id, Slot: 0})
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Read(testContext, s.identity(ms[0].Sequence)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("multi-member exception was served: %v", err)
		}
	})
}
