package fixture

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func signForTest(key []byte, c activationClaims) string {
	body, _ := json.Marshal(c)
	m := hmac.New(sha256.New, key)
	m.Write([]byte("dsea1."))
	m.Write(body)
	return "dsea1." + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// FuzzVerifyActivation: activation parsing never panics, and only an
// activation signed with the pre-staged key for this target, unexpired and
// above the retired generation, opens the path.
func FuzzVerifyActivation(f *testing.F) {
	key := []byte("pre-staged-emergency-key")
	now := time.Unix(1_800_000_000, 0)
	good := signForTest(key, activationClaims{Target: "demo-web", RestorationID: "er_x", Generation: 3, ExpiresAt: now.Add(time.Hour)})
	f.Add(good)
	f.Add(signForTest(key, activationClaims{Target: "demo-web", RestorationID: "er_x", Generation: 2, ExpiresAt: now.Add(time.Hour)}))
	f.Add("dsea1.e30.AA")
	f.Add("dsea1..")
	f.Add(signForTest([]byte("other"), activationClaims{Target: "demo-web", ExpiresAt: now.Add(time.Hour)}))
	f.Fuzz(func(t *testing.T, activation string) {
		c, err := verifyActivation(key, activation, "demo-web", now, 2)
		if err != nil {
			return
		}
		// Only the signed claims can be accepted (a different spelling of
		// the same bytes, such as non-canonical base64 padding bits, is the
		// same activation).
		if c.Target != "demo-web" || c.RestorationID != "er_x" || c.Generation != 3 || !c.ExpiresAt.Equal(now.Add(time.Hour)) {
			t.Fatalf("accepted claims %+v from %q", c, activation)
		}
	})
}
