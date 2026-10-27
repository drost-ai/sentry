package objstore

import (
	"crypto/sha256"
	"encoding/base64"
	"strconv"
)

func compositeChecksum(parts [][]byte) string {
	h := sha256.New()
	for _, d := range parts {
		h.Write(d)
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)) + "-" + strconv.Itoa(len(parts))
}

// Checksum is base64(SHA-256(data)).
func Checksum(data []byte) string {
	s := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(s[:])
}
