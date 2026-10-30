// Package satoken verifies Kubernetes projected service-account tokens
// (JWS compact serialization, RS256 or ES256) against a cluster issuer's
// public keys, for sensor enrollment (docs/e05-sensor-contract.md section
// 6). It accepts only short-lived tokens of one service account that name
// their pod and node; it uses the standard library only.
package satoken

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// MaxTokenBytes bounds a token.
const MaxTokenBytes = 16 << 10

// Skew is the clock difference tolerated between the issuer and the
// verifier.
const Skew = 60 * time.Second

// Expect is what a token must state.
type Expect struct {
	Issuer         string
	Audience       string
	Namespace      string
	ServiceAccount string
	// MaxLifetime bounds exp - iat.
	MaxLifetime time.Duration
}

// Claims are a verified token's statements.
type Claims struct {
	Issuer            string
	Subject           string
	IssuedAt, Expiry  time.Time
	ID                string
	Namespace         string
	ServiceAccount    string
	ServiceAccountUID string
	PodName, PodUID   string
	NodeName, NodeUID string
}

// ErrRefused wraps every reason a token is refused.
var ErrRefused = errors.New("service-account token refused")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, a...))
}

type header struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid"`
	Crit []string `json:"crit"`
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

type payload struct {
	Iss string   `json:"iss"`
	Sub string   `json:"sub"`
	Aud audience `json:"aud"`
	Exp *int64   `json:"exp"`
	Nbf *int64   `json:"nbf"`
	Iat *int64   `json:"iat"`
	Jti string   `json:"jti"`
	K8s *struct {
		Namespace      string `json:"namespace"`
		ServiceAccount *struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"serviceaccount"`
		Pod *struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"pod"`
		Node *struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"node"`
	} `json:"kubernetes.io"`
}

func decodeSegment(s string, out any) ([]byte, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return nil, err
		}
	}
	return raw, nil
}

// Verify checks token against keys and want at now and returns its
// claims.
func Verify(token string, keys []contract.JWK, want Expect, now time.Time) (Claims, error) {
	var c Claims
	if len(token) > MaxTokenBytes {
		return c, refuse("token too long")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return c, refuse("not a signed JWT")
	}
	var h header
	if _, err := decodeSegment(parts[0], &h); err != nil {
		return c, refuse("header: %v", err)
	}
	if len(h.Crit) > 0 {
		return c, refuse("critical header extensions are not supported")
	}
	sig, err := decodeSegment(parts[2], nil)
	if err != nil {
		return c, refuse("signature encoding: %v", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	verified := false
	for _, k := range keys {
		if h.Kid != "" && k.Kid != h.Kid {
			continue
		}
		if k.Alg != "" && k.Alg != h.Alg {
			continue
		}
		switch {
		case h.Alg == "RS256" && k.Kty == "RSA":
			pub, err := rsaKey(k)
			if err != nil {
				return c, refuse("key %s: %v", k.Kid, err)
			}
			verified = rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil
		case h.Alg == "ES256" && k.Kty == "EC":
			pub, err := ecKey(k)
			if err != nil {
				return c, refuse("key %s: %v", k.Kid, err)
			}
			if len(sig) == 64 {
				verified = ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
			}
		}
		if verified {
			break
		}
	}
	if !verified {
		if h.Alg != "RS256" && h.Alg != "ES256" {
			return c, refuse("algorithm %q is not RS256 or ES256", h.Alg)
		}
		return c, refuse("signature does not verify with the issuer's registered keys")
	}
	var p payload
	if _, err := decodeSegment(parts[1], &p); err != nil {
		return c, refuse("claims: %v", err)
	}
	if p.Iss != want.Issuer {
		return c, refuse("issuer %q is not the registered issuer", p.Iss)
	}
	audOK := false
	for _, a := range p.Aud {
		audOK = audOK || a == want.Audience
	}
	if !audOK {
		return c, refuse("audience does not include %s", want.Audience)
	}
	if p.Exp == nil || p.Iat == nil {
		return c, refuse("a bounded token (exp and iat) is required")
	}
	c.IssuedAt, c.Expiry = time.Unix(*p.Iat, 0).UTC(), time.Unix(*p.Exp, 0).UTC()
	switch {
	case !now.Before(c.Expiry.Add(Skew)):
		return c, refuse("expired at %s", c.Expiry.Format(time.RFC3339))
	case c.IssuedAt.After(now.Add(Skew)):
		return c, refuse("issued in the future")
	case p.Nbf != nil && time.Unix(*p.Nbf, 0).After(now.Add(Skew)):
		return c, refuse("not yet valid")
	case !c.Expiry.After(c.IssuedAt) || c.Expiry.Sub(c.IssuedAt) > want.MaxLifetime:
		return c, refuse("lifetime %s exceeds %s", c.Expiry.Sub(c.IssuedAt), want.MaxLifetime)
	}
	k8s := p.K8s
	if p.Sub != "system:serviceaccount:"+want.Namespace+":"+want.ServiceAccount || k8s == nil || k8s.Namespace != want.Namespace ||
		k8s.ServiceAccount == nil || k8s.ServiceAccount.Name != want.ServiceAccount {
		return c, refuse("subject %q is not service account %s/%s", p.Sub, want.Namespace, want.ServiceAccount)
	}
	if k8s.Pod == nil || !contract.ValidKubeUID(k8s.Pod.UID) || k8s.Pod.Name == "" {
		return c, refuse("the token is not bound to a pod")
	}
	if k8s.Node == nil || !contract.ValidKubeUID(k8s.Node.UID) || k8s.Node.Name == "" {
		return c, refuse("the token does not name its node (projected tokens of Kubernetes 1.30+ carry it)")
	}
	c.Issuer, c.Subject, c.ID = p.Iss, p.Sub, p.Jti
	c.Namespace, c.ServiceAccount, c.ServiceAccountUID = k8s.Namespace, k8s.ServiceAccount.Name, k8s.ServiceAccount.UID
	c.PodName, c.PodUID, c.NodeName, c.NodeUID = k8s.Pod.Name, k8s.Pod.UID, k8s.Node.Name, k8s.Node.UID
	return c, nil
}

// MinRSABits bounds accepted RSA keys.
const MinRSABits = 2048

func rsaKey(k contract.JWK) (*rsa.PublicKey, error) {
	n, err := base64.RawURLEncoding.Strict().DecodeString(k.N)
	if err != nil {
		return nil, fmt.Errorf("modulus: %w", err)
	}
	e, err := base64.RawURLEncoding.Strict().DecodeString(k.E)
	if err != nil || len(e) == 0 || len(e) > 4 {
		return nil, errors.New("exponent is not a small integer")
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	if pub.N.BitLen() < MinRSABits || pub.E < 3 || pub.E%2 == 0 {
		return nil, fmt.Errorf("RSA key of %d bits, exponent %d, is not accepted", pub.N.BitLen(), pub.E)
	}
	return pub, nil
}

func ecKey(k contract.JWK) (*ecdsa.PublicKey, error) {
	if k.Crv != "P-256" {
		return nil, fmt.Errorf("curve %q is not P-256", k.Crv)
	}
	x, errX := base64.RawURLEncoding.Strict().DecodeString(k.X)
	y, errY := base64.RawURLEncoding.Strict().DecodeString(k.Y)
	if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("coordinates are not 32-byte values")
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
}

// ValidKeys checks that every key of a JWKS is usable for verification.
func ValidKeys(keys []contract.JWK) error {
	if len(keys) == 0 {
		return errors.New("no keys")
	}
	for _, k := range keys {
		var err error
		switch k.Kty {
		case "RSA":
			_, err = rsaKey(k)
		case "EC":
			_, err = ecKey(k)
		default:
			err = fmt.Errorf("key type %q is not RSA or EC", k.Kty)
		}
		if err != nil {
			return fmt.Errorf("key %q: %w", k.Kid, err)
		}
	}
	return nil
}
