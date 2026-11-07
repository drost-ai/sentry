package store

import (
	"errors"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func protectionUsage(t *testing.T, s *Store) groupProtectionUsage {
	t.Helper()
	var used groupProtectionUsage
	if err := s.View(func(tx *Tx) error { _, err := tx.Get(groupProtectedUsage, "current", &used); return err }); err != nil {
		t.Fatal(err)
	}
	return used
}

func TestProtectionCapacityKeepsOtherOwnersAndReusesReleasedBudget(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	c := testGroupRetention()
	c.MaxProtectedRecords = 1
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	a, b := commitSensor(t, s, 1), commitSensor(t, s, 2)
	protect := func(id, kind, owner string, raw bool) error {
		return s.Update(func(tx *Tx) error { return tx.ProtectGroupEvidence(id, kind, owner, raw) })
	}
	if err := protect(a, "hold", "one", true); err != nil {
		t.Fatal(err)
	}
	if err := protect(a, "incident", "two", false); err != nil {
		t.Fatal(err)
	}
	before := protectionUsage(t, s)
	refused := func() {
		t.Helper()
		err := protect(b, "hold", "other", true)
		var api *contract.APIError
		if !errors.As(err, &api) || api.Code != contract.ErrUnavailable {
			t.Fatal("capacity did not refuse only the new record", err)
		}
		if got := protectionUsage(t, s); got != before {
			t.Fatal("refusal changed existing budget", got, before)
		}
	}
	refused()
	if err := s.Update(func(tx *Tx) error { return tx.ReleaseGroupEvidence(a, "hold", "one") }); err != nil {
		t.Fatal(err)
	}
	refused()
	if err := s.View(func(tx *Tx) error {
		obs, found, err := tx.SensorObservation(a)
		if err != nil || !found || obs.EvidenceID != a {
			t.Fatal("other owner's evidence lost", err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ReleaseGroupEvidence(a, "incident", "two") }); err != nil {
		t.Fatal(err)
	}
	if got := protectionUsage(t, s); got.Records != 0 || got.Bytes != 0 {
		t.Fatal("final owner did not free budget", got)
	}
	if err := protect(b, "hold", "other", true); err != nil {
		t.Fatal("released capacity not reusable", err)
	}
}

func TestProtectionByteBudgetReductionDoesNotEraseExistingProtection(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	c := testGroupRetention()
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	a, b := commitSensor(t, s, 1), commitSensor(t, s, 2)
	if err := s.Update(func(tx *Tx) error { return tx.ProtectGroupEvidence(a, "hold", "existing", true) }); err != nil {
		t.Fatal(err)
	}
	before := protectionUsage(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = e.open(t, nil)
	defer s.Close()
	c.MaxProtectedBytes = 1
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ProtectGroupEvidence(b, "hold", "new", true) }); err == nil {
		t.Fatal("new record bypassed reduced byte budget")
	}
	if got := protectionUsage(t, s); got != before {
		t.Fatal("lower limit erased or changed existing reservation", got, before)
	}
	if err := s.View(func(tx *Tx) error {
		needs, err := tx.GroupNeedsRaw(a)
		if !needs {
			t.Fatal("existing raw protection withdrawn")
		}
		if tx.GetRaw(groupProtectedByID, b) != nil {
			t.Fatal("failed reservation left an ID mapping")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(envelopeOf(t, s, a)) == 0 {
		t.Fatal("existing protected bytes lost")
	}
}
