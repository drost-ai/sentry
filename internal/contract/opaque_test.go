package contract

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// PF-12 LEAD-07: opaque (non-UTF-8) bytes survive the JSON evidence
// representation exactly, with a text projection beside them.
func TestOpaqueBytesRoundTripExactly(t *testing.T) {
	req := HTTPRequest{Method: "GET", Scheme: "http", Host: "demo.example", RequestURI: "/a?q=\xff", Proto: "HTTP/1.1",
		Headers:  map[string][]string{"X-Obs": {"plain", "a\xfeb"}, "X-Text": {"caf\u00e9"}},
		Trailers: map[string][]string{"X-T": {"z\xfdz"}}}
	resp := HTTPResponse{Status: 200, Origin: "upstream", Headers: map[string][]string{"X-Up": {"\x80"}}, Trailers: map[string][]string{"X-Up-T": {"ok", "\xc3"}}}
	for _, tc := range []struct {
		name string
		in   any
		out  any
	}{{"request", req, &HTTPRequest{}}, {"response", resp, &HTTPResponse{}}} {
		data, err := json.Marshal(tc.in)
		if err != nil {
			t.Fatal(err)
		}
		if !json.Valid(data) || !utf8.Valid(data) {
			t.Fatalf("%s: JSON is not valid UTF-8 text: %q", tc.name, data)
		}
		if !strings.Contains(string(data), `"opaque_values"`) || !strings.Contains(string(data), "\ufffd") {
			t.Fatalf("%s: projection or opaque values missing: %s", tc.name, data)
		}
		if err := json.Unmarshal(data, tc.out); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	data, _ := json.Marshal(req)
	var got HTTPRequest
	json.Unmarshal(data, &got)
	if got.RequestURI != req.RequestURI || got.Headers["X-Obs"][1] != "a\xfeb" || got.Headers["X-Obs"][0] != "plain" || got.Trailers["X-T"][0] != "z\xfdz" || got.Headers["X-Text"][0] != "caf\u00e9" || got.Opaque != nil {
		t.Fatalf("request bytes changed: %q %q %q", got.RequestURI, got.Headers, got.Trailers)
	}
	data, _ = json.Marshal(resp)
	var gotResp HTTPResponse
	json.Unmarshal(data, &gotResp)
	if gotResp.Headers["X-Up"][0] != "\x80" || gotResp.Trailers["X-Up-T"][1] != "\xc3" || gotResp.Trailers["X-Up-T"][0] != "ok" {
		t.Fatalf("response bytes changed: %q %q", gotResp.Headers, gotResp.Trailers)
	}
	// Valid UTF-8 needs no opaque entry.
	plain, _ := json.Marshal(HTTPRequest{RequestURI: "/", Headers: map[string][]string{"A": {"\u00e9"}}})
	if strings.Contains(string(plain), "opaque_values") {
		t.Fatalf("opaque entry for valid text: %s", plain)
	}
}

// An opaque entry must name a captured value whose text it projects to
// (which bytes were invalid is carried only by the entry), at most once;
// anything else is refused rather than silently changing evidence.
func TestOpaqueValuesMustMatchTheirProjection(t *testing.T) {
	good, _ := json.Marshal(HTTPRequest{RequestURI: "/", Headers: map[string][]string{"X": {"a\xffb"}}})
	for name, bad := range map[string]string{
		"other shape":   strings.Replace(string(good), `"base64":"Yf9i"`, `"base64":"Yf//Yg=="`, 1),
		"missing value": strings.Replace(string(good), `"name":"X"`, `"name":"Y"`, 1),
		"valid text":    strings.Replace(string(good), `"base64":"Yf9i"`, `"base64":"YWI="`, 1),
		"duplicate":     strings.Replace(string(good), `"opaque_values":[`, `"opaque_values":[{"field":"header","name":"X","index":0,"base64":"Yf9i"},`, 1),
		// PF-12 R2-04: Go readers call the decoder directly, without the
		// API's schema check, so the decoder bounds indexes itself.
		"negative index": strings.Replace(string(good), `"index":0`, `"index":-1`, 1),
		"index past end": strings.Replace(string(good), `"index":0`, `"index":1`, 1),
	} {
		if bad == string(good) {
			t.Fatalf("%s: test document unchanged: %s", name, good)
		}
		var r HTTPRequest
		if err := json.Unmarshal([]byte(bad), &r); err == nil {
			t.Errorf("%s accepted: %s", name, bad)
		}
	}
}

// FuzzOpaqueRoundTrip: any captured bytes survive the JSON representation
// exactly, and the JSON is always valid UTF-8.
func FuzzOpaqueRoundTrip(f *testing.F) {
	f.Add("/a?q=1", "value", "trailer")
	f.Add("/\xff", "a\xfeb", "\xc3")
	f.Add("/\xed\xa0\x80", "\xef\xbf\xbd", "\x80\x80")
	f.Fuzz(func(t *testing.T, uri, header, trailer string) {
		in := HTTPRequest{RequestURI: uri, Headers: map[string][]string{"X": {header, "plain"}}, Trailers: map[string][]string{"T": {trailer}}}
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		if !utf8.Valid(data) {
			t.Fatalf("JSON is not UTF-8: %q", data)
		}
		var out HTTPRequest
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("%v: %s", err, data)
		}
		if out.RequestURI != uri || out.Headers["X"][0] != header || out.Headers["X"][1] != "plain" || out.Trailers["T"][0] != trailer {
			t.Fatalf("bytes changed: %q %q %q", out.RequestURI, out.Headers, out.Trailers)
		}
	})
}

// FuzzOpaqueDecode: the decoder never panics on malformed input, and
// whatever it accepts re-encodes to a document it decodes identically.
func FuzzOpaqueDecode(f *testing.F) {
	good, _ := json.Marshal(HTTPRequest{RequestURI: "/\xff", Headers: map[string][]string{"X": {"a\xffb"}}, Trailers: map[string][]string{"T": {"\xfe"}}})
	f.Add(good)
	f.Add([]byte(`{"headers":{"X":["�"]},"opaque_values":[{"field":"header","name":"X","index":-1,"base64":"/w=="}]}`))
	f.Add([]byte(`{"headers":{"X":["�"]},"opaque_values":[{"field":"header","name":"X","index":9,"base64":"/w=="}]}`))
	f.Add([]byte(`{"request_uri":"�","opaque_values":[{"field":"request_uri","index":0,"base64":"/w=="}]}`))
	f.Add([]byte(`{"opaque_values":[{"field":"trailer","name":"","index":0,"base64":"!"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, pair := range [][2]any{{&HTTPRequest{}, &HTTPRequest{}}, {&HTTPResponse{}, &HTTPResponse{}}} {
			v, back := pair[0], pair[1]
			if err := json.Unmarshal(data, v); err != nil {
				continue
			}
			again, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("accepted %q but cannot re-encode: %v", data, err)
			}
			if err := json.Unmarshal(again, back); err != nil {
				t.Fatalf("re-encoded %q does not decode: %v", again, err)
			}
			if third, _ := json.Marshal(back); string(third) != string(again) {
				t.Fatalf("decode is not stable: %s vs %s", again, third)
			}
		}
	})
}
