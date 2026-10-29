package emergency

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKeys(t *testing.T) (*Signer, *Verifier, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := GenerateKey(RoleOperator, filepath.Join(dir, "op.key"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(RoleOperator, s.Public())
	if err != nil {
		t.Fatal(err)
	}
	return s, v, dir
}

func validActivation(s *Signer) Activation {
	now := time.Now().UTC()
	return Activation{Installation: "acme", Target: "web", RestorationID: NewRestorationID(), Generation: 1, Destination: "restoration",
		ClientAuth: "none", CertSHA256: strings.Repeat("a", 64), Reason: "drill", IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), KeyID: s.KeyID}
}

func TestTokenRoundTripAndTampering(t *testing.T) {
	s, v, _ := testKeys(t)
	a := validActivation(s)
	tok, err := s.Sign(ActivationPrefix, a)
	if err != nil {
		t.Fatal(err)
	}
	var got Activation
	if err := v.Open(ActivationPrefix, tok, &got); err != nil || got.RestorationID != a.RestorationID {
		t.Fatalf("open: %v %+v", err, got)
	}
	if err := v.Open(RetirementPrefix, tok, &got); err == nil {
		t.Fatal("activation opened as a retirement")
	}
	// Alter one bit of the signature's first byte: rewriting its last
	// characters can leave it unchanged (an Ed25519 signature's last byte
	// is below 0x10, so it is often already zero).
	body, sig, _ := strings.Cut(strings.TrimPrefix(tok, ActivationPrefix), ".")
	raw, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 1
	if err := v.Open(ActivationPrefix, ActivationPrefix+body+"."+base64.RawURLEncoding.EncodeToString(raw), &got); err == nil {
		t.Fatal("altered signature verified")
	}
	other, _ := GenerateKey(RoleOperator, filepath.Join(t.TempDir(), "other.key"))
	forged, _ := other.Sign(ActivationPrefix, a)
	if err := v.Open(ActivationPrefix, forged, &got); err == nil || !strings.Contains(err.Error(), "not authentic") {
		t.Fatalf("token signed by another key under a trusted key id: %v", err)
	}
	b := validActivation(other)
	foreign, _ := other.Sign(ActivationPrefix, b)
	if err := v.Open(ActivationPrefix, foreign, &got); err == nil || !strings.Contains(err.Error(), "untrusted key") {
		t.Fatalf("untrusted key: %v", err)
	}
}

func TestKeyFilesAndRoles(t *testing.T) {
	s, _, dir := testKeys(t)
	path := filepath.Join(dir, "op.key")
	if _, err := GenerateKey(RoleOperator, path); err == nil {
		t.Fatal("key file overwritten")
	}
	loaded, err := LoadKey(RoleOperator, path)
	if err != nil || loaded.KeyID != s.KeyID {
		t.Fatalf("load: %v", err)
	}
	if _, err := LoadKey(RoleFrontDoor, path); err == nil {
		t.Fatal("operator key loaded as a front door key")
	}
	os.Chmod(path, 0o644)
	if _, err := LoadKey(RoleOperator, path); err == nil {
		t.Fatal("group-readable key accepted")
	}
	if _, err := NewVerifier(RoleFrontDoor, s.Public()); err == nil {
		t.Fatal("operator public key trusted for front door receipts")
	}
	pub := s.Public()
	pub.KeyID = "op_0000000000000000"
	if _, err := NewVerifier(RoleOperator, pub); err == nil {
		t.Fatal("public key with a wrong id accepted")
	}
	data, _ := json.Marshal(s.Public())
	os.WriteFile(filepath.Join(dir, "op.pub"), data, 0o644)
	if _, err := LoadPublicKey(filepath.Join(dir, "op.pub")); err != nil {
		t.Fatal(err)
	}
}

func TestActivationValidation(t *testing.T) {
	s, _, _ := testKeys(t)
	for name, mutate := range map[string]func(*Activation){
		"short":       func(a *Activation) { a.ExpiresAt = a.IssuedAt.Add(30 * time.Second) },
		"long":        func(a *Activation) { a.ExpiresAt = a.IssuedAt.Add(5 * time.Hour) },
		"no reason":   func(a *Activation) { a.Reason = " " },
		"generation":  func(a *Activation) { a.Generation = 0 },
		"auth":        func(a *Activation) { a.ClientAuth = "optional" },
		"cert":        func(a *Activation) { a.CertSHA256 = "ABC" },
		"id":          func(a *Activation) { a.RestorationID = "er_" + a.RestorationID[3:] },
		"destination": func(a *Activation) { a.Destination = "Rest Oration" },
	} {
		a := validActivation(s)
		mutate(&a)
		if a.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestRestorationIDs(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		id := NewRestorationID()
		if !idPattern.MatchString(id) || seen[id] {
			t.Fatalf("restoration id %q", id)
		}
		seen[id] = true
	}
}

func FuzzOpenToken(f *testing.F) {
	dir := f.TempDir()
	s, _ := GenerateKey(RoleOperator, filepath.Join(dir, "op.key"))
	v, _ := NewVerifier(RoleOperator, s.Public())
	tok, _ := s.Sign(ActivationPrefix, validActivation(s))
	f.Add(tok)
	f.Add("dsea2.e30.")
	f.Add("dsea1." + strings.TrimPrefix(tok, ActivationPrefix))
	f.Fuzz(func(t *testing.T, token string) {
		var a Activation
		if v.Open(ActivationPrefix, token, &a) == nil && token != tok {
			// Only a token this key signed may open; any other success
			// would be a forgery.
			body, _, _ := strings.Cut(strings.TrimPrefix(token, ActivationPrefix), ".")
			tb, _, _ := strings.Cut(strings.TrimPrefix(tok, ActivationPrefix), ".")
			if body != tb {
				t.Fatalf("forged token opened: %q", token)
			}
		}
	})
}

func FuzzVerifyChain(f *testing.F) {
	dir := f.TempDir()
	s, _ := GenerateKey(RoleFrontDoor, filepath.Join(dir, "fd.key"))
	v, _ := NewVerifier(RoleFrontDoor, s.Public())
	e := AuditEntry{Seq: 1, At: time.Now().UTC(), Installation: "acme", Target: "web", Kind: AuditStarted}
	line, _ := s.SignEntry(&e)
	f.Add(line, []byte("{}"))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		entries, err := v.VerifyChain([][]byte{a, b}, "")
		if err == nil && (len(entries) != 2 || entries[0].Seq != 1 || entries[1].Seq != 2) {
			t.Fatalf("verified a broken chain: %+v", entries)
		}
	})
}
