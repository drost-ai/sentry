package store

import (
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// HTTP groups are retired under sealed custody only. An HTTP group without
// sealed custody cannot be admitted any more, but a catalog written by an
// early build of the prototype may hold one. Retirement must leave it alone
// however overdue it is, with admission on or off, because that path would
// drop the group's slots without the members' other rows.
func TestHTTPGroupWithoutSealedCustodyIsNeverRetired(t *testing.T) {
	e := newEnv(t)
	now := time.Now().UTC()
	open := func(admit bool) *Store {
		s, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, Clock: func() time.Time { return now }, ExperimentalGroupedHTTP: admit})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open(true)
	c := testGroupRetention()
	if c.CustodyMode != "" {
		t.Fatal("fixture: this test needs group retention without sealed custody")
	}
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	identity := contract.EvidenceIdentity{Installation: testInstallation, Target: "demo-web", Producer: "gw-1", Epoch: "fenceepoch0000000000aa", Sequence: 1}
	// Admission refuses such a record now.
	if err := s.View(func(tx *Tx) error {
		rec := &contract.ProducerRecord{Kind: contract.KindHTTPTransaction, Identity: identity, HTTP: &contract.HTTPTransaction{}}
		if tx.groupedHTTPRecord(rec, false) {
			t.Fatal("a catalog without sealed custody admits grouped HTTP")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// What an early prototype build left behind: an HTTP group, closed,
	// sealed long ago, with no pending custody.
	var group string
	if err := s.Update(func(tx *Tx) error {
		g, restore, err := tx.beginHTTPGroup(&contract.ProducerRecord{Identity: identity}, identity.EvidenceID())
		if err != nil {
			return err
		}
		restore()
		sealed := now.Add(-30 * 24 * time.Hour)
		g.Closed, g.SealedAt, g.Count = true, &sealed, 1
		group = g.ID
		return tx.putEvidenceGroup(g)
	}); err != nil {
		t.Fatal(err)
	}
	check := func(when string, s *Store) {
		t.Helper()
		if err := s.Update(func(tx *Tx) error {
			for _, retire := range []func() (GroupRetirement, error){
				func() (GroupRetirement, error) { return tx.RetireEvidenceGroup(group, func(*Tx) error { return nil }) },
				func() (GroupRetirement, error) {
					return tx.RetireEvidenceGroupForPolicy(group, 1, 1, func(*Tx) error { return nil })
				},
			} {
				out, err := retire()
				if err != nil {
					return err
				}
				if out.Deferred != DeferredHTTPLayoutIncomplete || out.Raw != 0 || out.Derived != 0 {
					t.Fatalf("%s: an HTTP group without sealed custody was not left alone: %+v", when, out)
				}
			}
			g, err := tx.EvidenceGroup(group)
			if err != nil {
				return err
			}
			if g == nil || g.Kind != GroupKindHTTP || g.SealedCustody() || g.RawRetiredAt != nil || g.DerivedRetiredAt != nil {
				t.Fatalf("%s: the group changed: %+v", when, g)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	check("admission on", s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open(false)
	defer s.Close()
	check("reopened with admission off", s)
}
