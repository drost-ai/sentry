package retention

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func FuzzCatalogPair(f *testing.F) {
	id := contract.EvidenceIdentity{Installation: "fixture", Target: "demo-web", Producer: "sensor-1", Epoch: "pairedfuzz0001", Sequence: 1}.EvidenceID()
	at := time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)
	p := catalogPair{Version: 1, Target: "demo-web", Subject: id, Policy: 1, Raw: &catalogOutcome{ID: contract.NewID("dl"), CreatedAt: at, UpdatedAt: at}, Derived: &catalogOutcome{ID: contract.NewID("dl"), CreatedAt: at, UpdatedAt: at}}
	raw, _ := json.Marshal(p)
	f.Add(raw)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"version":1,"raw":null,"derived":null}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 65536 {
			return
		}
		var p catalogPair
		if json.Unmarshal(raw, &p) != nil || p.validate(p.Subject) != nil {
			return
		}
		key := p.dueKey()
		if p.count() < 1 || p.count() > 2 || key == "" {
			t.Fatal("valid pair has no bounded membership/index")
		}
		for _, phase := range []string{KindRaw, KindDerived} {
			in := p.intent(phase)
			want := p.Raw
			if phase == KindDerived {
				want = p.Derived
			}
			if (in == nil) != (want == nil) {
				t.Fatal("pair changed phase membership")
			}
			if in != nil && (in.ID != want.ID || in.Kind != phase || in.Target != p.Target || !in.CreatedAt.Equal(want.CreatedAt) || !in.UpdatedAt.Equal(want.UpdatedAt) || in.Reason != "" || in.Attempts != 0 || len(in.Blobs) != 0 || in.State != contract.IntentDone || !in.CatalogOnly || in.Subject != p.Subject || in.Policy != p.Policy) {
				t.Fatal("pair changes outcome semantics")
			}
		}
		enc, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var again catalogPair
		if json.Unmarshal(enc, &again) != nil || again.validate(p.Subject) != nil || again.dueKey() != key || again.count() != p.count() {
			t.Fatal("pair round trip changes identity")
		}
	})
}
