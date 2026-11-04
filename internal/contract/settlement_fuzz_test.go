package contract

import (
	"encoding/json"
	"testing"
)

func FuzzDecodeProducerSettlement(f *testing.F) {
	for _, raw := range []string{
		`{"format":"drost.sentry.producer-settlement.v2","epoch":"0123456789abcdef","settled_through":1,"idempotency_key":"ss2_0000000000000001"}`,
		`{"format":"drost.sentry.producer-settlement.v2","epoch":"0123456789abcdef","settled_through":18446744073709551615,"idempotency_key":"ss2_ffffffffffffffff"}`,
		`{"format":"drost.sentry.producer-settlement.v1","epoch":"0123456789abcdef","settled_through":2,"idempotency_key":"legacy-key","absent":[{"from_sequence":1,"to_sequence":2,"reason":"lost"}]}`,
		`{"format":"drost.sentry.producer-settlement.v2","epoch":"0123456789abcdef","settled_through":2,"idempotency_key":"ss2_0000000000000001"}`,
		`{`,
	} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		var r ProducerSettlement
		if err := DecodeBytes(raw, &r); err != nil {
			return
		}
		if r.Format == FormatProducerSettlementV2 && r.IdempotencyKey != BoundedSettlementKey(r.SettledThrough) {
			t.Fatal("accepted noncanonical key")
		}
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var again ProducerSettlement
		if err := DecodeBytes(b, &again); err != nil {
			t.Fatal(err)
		}
	})
}
