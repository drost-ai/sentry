package contract

import (
	"encoding/binary"
	"encoding/json"
	"reflect"
	"testing"
)

// FuzzDecodeEdgeDocuments: the E02 documents decode without panicking; an
// accepted document passes its own schema and decodes again after
// re-encoding.
func FuzzDecodeEdgeDocuments(f *testing.F) {
	for _, s := range []string{
		`{"format":"drost.sentry.gateway-membership.v1","target":"demo-web","generation":1,"gateways":[{"name":"gw-1","executor":"pr_aaaaaaaaaaaaaaaaaaaaaaaaaa"}],"updated_at":"2026-01-01T00:00:00Z"}`,
		`{"gateways":["gw-1"],"reason":"r","duration_seconds":60,"idempotency_key":"restoration-0001"}`,
		`{"reason":"token file lost"}`,
		`{"format":"drost.sentry.executor-ack.v2","target":"t","set_revision":1,"applied_at":"2026-01-01T00:00:00Z","gateway_clock":"2026-01-01T00:00:00Z","results":[],"instance":{"lineage":"aaaaaaaaaaaaaaaaaaaaaaaaaa","counter":1},"trust_rule":"r","trust_revision":1}`,
		`{"format":"drost.sentry.endpoint-snapshot.v1","target":"demo-web","revision":1,"generated_at":"2026-01-01T00:00:00Z","endpoints":[{"id":"a","address":"127.0.0.1:1","ready":true}]}`,
		`{"format":"drost.sentry.executor-ack.v2","target":"t","set_revision":1048577,"applied_at":"2026-01-01T00:00:00Z","gateway_clock":"2026-01-01T00:00:00Z","results":[],"instance":{"lineage":"aaaaaaaaaaaaaaaaaaaaaaaaaa","counter":1},"trust_rule":"r","trust_revision":1,"restore_incarnation":"mg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}`,
		`{"format":"drost.sentry.policy-set.v1","target":"demo-web","set_revision":1048577,"generated_at":"2026-01-01T00:00:00Z","server_time":"2026-01-01T00:00:00Z","policies":[],"protected":{"routes":[],"methods":[]},"new_actions_suspended":false,"restore_incarnation":"mg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}`,
		`{"format":"drost.sentry.producer-batch-receipt.v1","results":[{"index":499,"status":"rejected","error":{"code":"schema_violation","message":"m"}}]}`,
		`[`,
	} {
		f.Add(uint8(0), []byte(s))
	}
	types := []reflect.Type{reflect.TypeOf(GatewayMembership{}), reflect.TypeOf(EmergencyRestorationRequest{}), reflect.TypeOf(ExecutorAck{}),
		reflect.TypeOf(EndpointSnapshot{}), reflect.TypeOf(ActionRequest{}), reflect.TypeOf(ProducerRecord{}), reflect.TypeOf(TargetConfig{}),
		reflect.TypeOf(ReissueRestorationRequest{}), reflect.TypeOf(PolicySet{}), reflect.TypeOf(ProducerBatchReceipt{})}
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

// FuzzPartManifest: a manifest validate accepts lists its segments in index
// order, each starting where the previous segment or gap ended, so the
// segments and gaps tile [0, end) without overlap.
func FuzzPartManifest(f *testing.F) {
	f.Add([]byte{0, 0, 0, 10, 0, 10, 0, 5, 1, 15, 0, 5})
	f.Fuzz(func(t *testing.T, data []byte) {
		m := PartManifest{Part: PartRequestBody}
		for len(data) >= 4 {
			isGap := data[0]&1 == 1
			off := int64(binary.BigEndian.Uint16(data[0:2]) >> 1)
			length := int64(binary.BigEndian.Uint16(data[2:4]))
			data = data[4:]
			if isGap {
				m.Gaps = append(m.Gaps, ByteRange{Offset: off, Length: length})
			} else {
				m.Segments = append(m.Segments, SegmentRef{Sequence: 1, Index: len(m.Segments), Offset: off, Length: length})
			}
		}
		if m.validate() != nil {
			return
		}
		covered := map[int64]bool{}
		mark := func(off, length int64) {
			for i := off; i < off+length && length < 1<<16; i++ {
				if covered[i] {
					t.Fatalf("byte %d covered twice in %+v", i, m)
				}
				covered[i] = true
			}
		}
		for _, s := range m.Segments {
			mark(s.Offset, s.Length)
		}
		for _, g := range m.Gaps {
			mark(g.Offset, g.Length)
		}
		for i := int64(0); i < int64(len(covered)); i++ {
			if !covered[i] {
				t.Fatalf("byte %d not covered in %+v", i, m)
			}
		}
	})
}

// FuzzOpenClosure (EC-14 EL-05): a closure receipt reaching the platform is
// operator-supplied input. Parsing never panics; only a receipt signed with
// the emergency key is accepted, its claims exactly the signed ones, and an
// activation or retirement is never accepted as a receipt.
func FuzzOpenClosure(f *testing.F) {
	key := []byte("pre-staged-emergency-key")
	claims := ClosureClaims{Target: "demo-web", RestorationID: "er_aaaaaaaaaaaaaaaaaaaaaaaaaa", Generation: 4, Cause: "retired", ConnectionsClosed: 2}
	f.Add(SignClosure(key, claims))
	f.Add(SignActivation(key, ActivationClaims{Target: "demo-web", Generation: 4}))
	f.Add(SignRetirement(key, RetirementClaims{Target: "demo-web", Generation: 4}))
	f.Add(SignClosure([]byte("other"), claims))
	f.Add("dsec1.e30.AA")
	f.Add("dsec1..")
	f.Fuzz(func(t *testing.T, receipt string) {
		c, err := OpenClosure(key, receipt)
		if err != nil {
			return
		}
		if c != claims {
			t.Fatalf("accepted claims %+v from %q", c, receipt)
		}
	})
}
