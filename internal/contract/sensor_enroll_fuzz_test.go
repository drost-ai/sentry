package contract

import (
	"encoding/json"
	"reflect"
	"testing"
)

// FuzzDecodeSensorEnrollmentDocuments: the enrollment binding, the node
// agent's enrollment request and the source registration decode without
// panicking; an accepted document passes its own schema and decodes again
// after re-encoding.
func FuzzDecodeSensorEnrollmentDocuments(f *testing.F) {
	for _, s := range []string{
		`{"cluster":"kc_00000000000000000000000000000000","issuer":"https://kubernetes.default.svc","keys":[{"kty":"RSA","kid":"k","alg":"RS256","use":"sig","n":"AQAB","e":"AQAB"}],"namespace":"e05-sensor","service_account":"sentry-sensor"}`,
		`{"binding":"e05-dctl","service_account_token":"a.b.c"}`,
		`{"target":"demo-web","producer":"sn-0-1","cluster":"kc_00000000000000000000000000000000","node_uid":"2e98199c-4708-415c-bb8f-fd7322eb5a14","kinds":["process_exec","sensor_heartbeat"],"enrollment":"e05-dctl"}`,
		`{`,
	} {
		f.Add(uint8(0), []byte(s))
	}
	types := []reflect.Type{reflect.TypeOf(SensorEnrollmentRequest{}), reflect.TypeOf(SensorEnrollRequest{}), reflect.TypeOf(SensorSourceRequest{})}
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
