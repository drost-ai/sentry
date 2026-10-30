// Package satokentest is a TEST-ONLY Kubernetes service-account token
// issuer: it signs projected tokens the way a cluster's issuer does, for
// enrollment tests without a cluster. It is never linked into a release
// binary.
package satokentest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Issuer signs service-account tokens with one RSA (RS256) or EC P-256
// (ES256) key.
type Issuer struct {
	URL string
	Kid string
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
}

// NewRSA returns an RS256 issuer.
func NewRSA(url, kid string) *Issuer {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return &Issuer{URL: url, Kid: kid, rsa: k}
}

// NewEC returns an ES256 issuer.
func NewEC(url, kid string) *Issuer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return &Issuer{URL: url, Kid: kid, ec: k}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// JWK is the issuer's public key as its JWKS document publishes it.
func (i *Issuer) JWK() contract.JWK {
	if i.rsa != nil {
		return contract.JWK{Kty: "RSA", Kid: i.Kid, Alg: "RS256", Use: "sig", N: b64(i.rsa.N.Bytes()), E: b64(big.NewInt(int64(i.rsa.E)).Bytes())}
	}
	pt, _ := i.ec.PublicKey.Bytes()
	return contract.JWK{Kty: "EC", Kid: i.Kid, Alg: "ES256", Use: "sig", Crv: "P-256", X: b64(pt[1:33]), Y: b64(pt[33:65])}
}

// Pod is what a projected token is bound to.
type Pod struct {
	Namespace, ServiceAccount string
	PodName, PodUID           string
	NodeName, NodeUID         string
}

// Token signs a projected token for pod with audience, issued at iat and
// valid for ttl. Edit, when set, changes the claims before signing.
func (i *Issuer) Token(pod Pod, audience string, iat time.Time, ttl time.Duration, edit func(claims map[string]any)) string {
	claims := map[string]any{
		"iss": i.URL, "sub": "system:serviceaccount:" + pod.Namespace + ":" + pod.ServiceAccount, "aud": []string{audience},
		"iat": iat.Unix(), "nbf": iat.Unix(), "exp": iat.Add(ttl).Unix(), "jti": "jti-" + pod.PodUID,
		"kubernetes.io": map[string]any{
			"namespace":      pod.Namespace,
			"serviceaccount": map[string]any{"name": pod.ServiceAccount, "uid": "00000000-0000-4000-8000-0000000000aa"},
			"pod":            map[string]any{"name": pod.PodName, "uid": pod.PodUID},
			"node":           map[string]any{"name": pod.NodeName, "uid": pod.NodeUID},
		},
	}
	if edit != nil {
		edit(claims)
	}
	alg := "RS256"
	if i.ec != nil {
		alg = "ES256"
	}
	hdr, _ := json.Marshal(map[string]any{"alg": alg, "kid": i.Kid})
	body, _ := json.Marshal(claims)
	signing := b64(hdr) + "." + b64(body)
	digest := sha256.Sum256([]byte(signing))
	var sig []byte
	if i.rsa != nil {
		sig, _ = rsa.SignPKCS1v15(rand.Reader, i.rsa, crypto.SHA256, digest[:])
	} else {
		r, s, _ := ecdsa.Sign(rand.Reader, i.ec, digest[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
	return signing + "." + b64(sig)
}
