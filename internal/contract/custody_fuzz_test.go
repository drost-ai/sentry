package contract

import (
	"encoding/json"
	"reflect"
	"testing"
)

// FuzzDecodeCustodyDocuments: the E03 custody requests (retention plans and
// policies, holds, preservation, backups) decode without panicking; an
// accepted document passes its own schema and decodes again after
// re-encoding.
func FuzzDecodeCustodyDocuments(f *testing.F) {
	for _, s := range []string{
		`{"policy":{"format":"drost.sentry.retention-policy.v1","target":"demo-web","enabled":true,"raw_seconds":60,"derived_seconds":86400,"scope":{"installation":"i","catalog_id":"ct_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}}`,
		`{"plan_id":"rp_aaaaaaaaaaaaaaaaaaaaaaaaaa","reason":"r"}`,
		`{"target":"demo-web","evidence_ids":["ev1_00000000000000000000000000000000"],"reason":"r","idempotency_key":"hold-00001"}`,
		`{"target":"demo-web","incident_id":"in_aaaaaaaaaaaaaaaaaaaaaaaaaa","incident_revision":1,"reason":"r","idempotency_key":"preserve-0001"}`,
		`{"reason":"nightly"}`,
		`{`,
	} {
		f.Add(uint8(0), []byte(s))
	}
	types := []reflect.Type{reflect.TypeOf(RetentionPlanRequest{}), reflect.TypeOf(ApplyRetentionRequest{}), reflect.TypeOf(HoldRequest{}),
		reflect.TypeOf(ReleaseHoldRequest{}), reflect.TypeOf(PreservationRequest{}), reflect.TypeOf(BackupRequest{})}
	f.Fuzz(func(t *testing.T, kind uint8, data []byte) {
		typ := types[int(kind)%len(types)]
		v := reflect.New(typ)
		if err := DecodeBytes(data, v.Interface()); err != nil {
			return
		}
		if vs := ValidateDocument(v.Elem().Interface()); len(vs) > 0 {
			t.Fatalf("accepted %s fails its own schema: %v", typ, vs)
		}
		out, err := json.Marshal(v.Interface())
		if err != nil {
			t.Fatal(err)
		}
		if err := DecodeBytes(out, reflect.New(typ).Interface()); err != nil {
			t.Fatalf("re-encoded %s refused: %v", typ, err)
		}
	})
}

// FuzzDecodeCursor: a cursor string never panics the decoder; one it
// accepts names this installation at a generation no later than the
// current one and encodes back to the same string (E03 SC-12 restore
// generations).
func FuzzDecodeCursor(f *testing.F) {
	for _, c := range []Cursor{{Installation: "inst", Sequence: 7}, {Installation: "inst", Generation: 2, Sequence: 1 << 40}} {
		f.Add(uint8(c.Generation), c.Encode())
	}
	f.Add(uint8(0), "c1_zzzzzzzz_0000000000000001")
	f.Add(uint8(3), "")
	f.Fuzz(func(t *testing.T, gen uint8, s string) {
		generation := int(gen % 8)
		c, err := DecodeCursor("inst", generation, s)
		if err != nil || s == "" {
			return
		}
		if c.Installation != "inst" || c.Generation > generation {
			t.Fatalf("accepted %q as %+v at generation %d", s, c, generation)
		}
		if c.Encode() != s {
			t.Fatalf("%q decoded to %+v, which encodes as %q", s, c, c.Encode())
		}
	})
}
