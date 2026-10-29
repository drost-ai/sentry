// Package credential generates Sentry machine tokens and their stored
// digests. It has no dependencies so both the platform and drostctl (which
// must not link the catalog) can use it.
package credential

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

var rolePrefix = map[string]string{
	"admin":     "adm",
	"producer":  "prd",
	"executor":  "exe",
	"reader":    "rdr",
	"defender":  "dfn",
	"custodian": "cst",
	"sensor":    "sns",
}

// NewToken returns a fresh 256-bit token for role and its SHA-256 digest.
func NewToken(role string) (token, digest string) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic("credential: crypto/rand failed: " + err.Error())
	}
	token = "sst_" + rolePrefix[role] + "_" + base64.RawURLEncoding.EncodeToString(raw[:])
	return token, Digest(token)
}

// Digest is the stored form of a token.
func Digest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
