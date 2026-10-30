package satoken

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/satoken/satokentest"
)

var pod = satokentest.Pod{Namespace: "e05-sensor", ServiceAccount: "sentry-sensor", PodName: "sentry-sensor-abcde",
	PodUID: "11111111-1111-4111-8111-111111111111", NodeName: "node-a", NodeUID: "22222222-2222-4222-8222-222222222222"}

func expect(iss string) Expect {
	return Expect{Issuer: iss, Audience: contract.SensorEnrollmentAudience, Namespace: "e05-sensor", ServiceAccount: "sentry-sensor", MaxLifetime: 2 * time.Hour}
}

func TestVerifyAcceptsProjectedTokens(t *testing.T) {
	now := time.Now()
	for _, iss := range []*satokentest.Issuer{satokentest.NewRSA("https://kubernetes.default.svc.cluster.local", "k1"), satokentest.NewEC("https://oidc.example/id/1", "e1")} {
		tok := iss.Token(pod, contract.SensorEnrollmentAudience, now.Add(-time.Minute), 10*time.Minute, nil)
		c, err := Verify(tok, []contract.JWK{iss.JWK()}, expect(iss.URL), now)
		if err != nil {
			t.Fatalf("%s: %v", iss.Kid, err)
		}
		if c.NodeUID != pod.NodeUID || c.PodUID != pod.PodUID || c.NodeName != "node-a" || c.ServiceAccount != "sentry-sensor" {
			t.Fatalf("claims %+v", c)
		}
	}
}

func TestVerifyRefuses(t *testing.T) {
	iss := satokentest.NewRSA("https://issuer.example", "k1")
	other := satokentest.NewRSA("https://issuer.example", "k1")
	keys := []contract.JWK{iss.JWK()}
	now := time.Now()
	good := func(edit func(map[string]any)) string {
		return iss.Token(pod, contract.SensorEnrollmentAudience, now.Add(-time.Minute), 10*time.Minute, edit)
	}
	tamper := func(tok string) string {
		parts := strings.Split(tok, ".")
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		parts[1] = base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(raw), "node-a", "node-b", 1)))
		return strings.Join(parts, ".")
	}
	noneAlg := func(tok string) string {
		parts := strings.Split(tok, ".")
		parts[0] = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
		return parts[0] + "." + parts[1] + "."
	}
	cases := map[string]string{
		"wrong issuer":         iss.Token(pod, contract.SensorEnrollmentAudience, now, time.Hour, func(c map[string]any) { c["iss"] = "https://elsewhere" }),
		"API server audience":  iss.Token(pod, "https://kubernetes.default.svc", now, time.Hour, nil),
		"expired":              iss.Token(pod, contract.SensorEnrollmentAudience, now.Add(-2*time.Hour), 10*time.Minute, nil),
		"no expiry":            good(func(c map[string]any) { delete(c, "exp") }),
		"long-lived":           iss.Token(pod, contract.SensorEnrollmentAudience, now.Add(-time.Minute), 48*time.Hour, nil),
		"another account":      good(func(c map[string]any) { c["sub"] = "system:serviceaccount:e05-sensor:default" }),
		"no pod":               good(func(c map[string]any) { delete(c["kubernetes.io"].(map[string]any), "pod") }),
		"no node":              good(func(c map[string]any) { delete(c["kubernetes.io"].(map[string]any), "node") }),
		"another key":          other.Token(pod, contract.SensorEnrollmentAudience, now, time.Hour, nil),
		"tampered claims":      tamper(good(nil)),
		"alg none":             noneAlg(good(nil)),
		"not a JWT":            "abc.def",
		"kid of no key":        satokentest.NewRSA("https://issuer.example", "k2").Token(pod, contract.SensorEnrollmentAudience, now, time.Hour, nil),
		"issued in the future": iss.Token(pod, contract.SensorEnrollmentAudience, now.Add(time.Hour), 10*time.Minute, nil),
	}
	for name, tok := range cases {
		if _, err := Verify(tok, keys, expect(iss.URL), now); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}

func TestValidKeys(t *testing.T) {
	if err := ValidKeys([]contract.JWK{satokentest.NewRSA("u", "a").JWK(), satokentest.NewEC("u", "b").JWK()}); err != nil {
		t.Fatal(err)
	}
	weak := satokentest.NewRSA("u", "a").JWK()
	weak.N = weak.N[:100]
	for name, keys := range map[string][]contract.JWK{
		"none":     nil,
		"weak RSA": {weak},
		"bad kty":  {{Kty: "oct", Kid: "x"}},
		"bad EC":   {{Kty: "EC", Crv: "P-256", X: "AAAA", Y: "AAAA"}},
	} {
		if ValidKeys(keys) == nil {
			t.Errorf("%s keys accepted", name)
		}
	}
}

// Arbitrary tokens never panic the verifier.
func FuzzVerify(f *testing.F) {
	iss := satokentest.NewRSA("https://issuer.example", "k1")
	now := time.Now()
	f.Add(iss.Token(pod, contract.SensorEnrollmentAudience, now, time.Hour, nil))
	f.Add("eyJhbGciOiJSUzI1NiJ9.e30.AAAA")
	keys := []contract.JWK{iss.JWK(), satokentest.NewEC("https://issuer.example", "e1").JWK()}
	f.Fuzz(func(t *testing.T, tok string) {
		if c, err := Verify(tok, keys, expect(iss.URL), now); err == nil && c.NodeUID == "" {
			t.Fatal("accepted a token without a node")
		}
	})
}
