package api_test

import (
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestMetadataHistoryUsesTargetScopeAndTruthfulUnknownHistory(t *testing.T) {
	cfg := retention.MetadataConfig{}
	cfg.Outcomes.LookupSeconds = 60
	cfg.Tombstones.LookupSeconds = 60
	env, reader, _ := setup(t, testenv.Options{Metadata: &cfg})
	traffic(t, env, "POST /upload")
	ids := env.WaitTransactions(1, 10*time.Second)
	rec, _, err := env.Store().RawRecord(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	q := contract.MetadataHistoryQuery{Target: rec.Identity.Target, Producer: rec.Identity.Producer, Epoch: rec.Identity.Epoch, Sequence: rec.Identity.Sequence}
	r := reader.do("POST", "/v1/evidence/history/query", q)
	if r.Status != 200 {
		t.Fatalf("history %d %s", r.Status, r.Body)
	}
	var h contract.MetadataHistory
	r.into(t, &h)
	if h.State != "committed" || h.EvidenceID != ids[0] {
		t.Fatalf("history %+v", h)
	}
	q.Target = "other-target"
	if r := reader.do("POST", "/v1/evidence/history/query", q); r.Status != 403 {
		t.Fatalf("foreign target %d %s", r.Status, r.Body)
	}
	missing := "ev1_00000000000000000000000000000001"
	for _, path := range []string{"/v1/observations/", "/v1/sensor/observations/"} {
		r := reader.do("GET", path+missing, nil)
		if r.Status != 404 {
			t.Fatalf("missing metadata %d %s", r.Status, r.Body)
		}
		var e contract.ErrorBody
		r.into(t, &e)
		if e.Error.Details["history_horizon"] == "" || e.Error.Details["history_horizon_basis"] != "derived_expired_at" {
			t.Fatalf("unknown history has no horizon: %+v", e)
		}
	}
}
