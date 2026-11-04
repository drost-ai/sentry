package platform_test

import (
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestArchiveHealthDoesNotReportUnreadableStateAsHealthy(t *testing.T) {
	env := testenv.Start(t, testenv.Options{NoGateway: true, Archive: "local"})
	var overall string
	health := func() contract.ComponentHealth {
		var h contract.Health
		if err := env.AdminClient().Do(t.Context(), "GET", "/v1/health", nil, &h); err != nil {
			t.Fatal(err)
		}
		overall = h.Status
		for _, c := range h.Components {
			if c.Component == "archive" {
				return c
			}
		}
		t.Fatal("archive component missing")
		return contract.ComponentHealth{}
	}
	if c := health(); c.Status != "ok" {
		t.Fatalf("initial archive %+v", c)
	}
	id := contract.NewID("sg")
	if err := env.Store().Update(func(tx *store.Tx) error { return tx.PutRaw("archive_segments", id, []byte("{")) }); err != nil {
		t.Fatal(err)
	}
	if c := health(); overall != "degraded" || c.Status != "degraded" || c.LastSeen != nil || strings.Contains(c.Detail, "0 records pending") {
		t.Fatalf("unreadable archive was presented as healthy/current: %+v", c)
	}
	if err := env.Store().Update(func(tx *store.Tx) error { return tx.Delete("archive_segments", id) }); err != nil {
		t.Fatal(err)
	}
	if c := health(); c.Status != "ok" || c.LastSeen == nil {
		t.Fatalf("archive recovery not reflected: %+v", c)
	}
}
