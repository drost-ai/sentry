// Command releaseevidence verifies a sealed evaluation evidence directory.
// The policy argument is the independently retained evaluation trust policy.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/drost-ai/sentry/internal/release"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: releaseevidence EVIDENCE_DIR TRUST_POLICY")
		os.Exit(2)
	}
	if err := verify(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "releaseevidence:", err)
		os.Exit(1)
	}
	fmt.Println("Evaluation evidence checksums and manifest signature verified")
}

func verify(dir, trust string) error {
	inventory, err := os.Open(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return err
	}
	defer inventory.Close()
	sealed := map[string][]byte{}
	rows := bufio.NewScanner(inventory)
	for rows.Scan() {
		digest, name, ok := strings.Cut(rows.Text(), "  ")
		if !ok || name == "" || name == "." || name == ".." || name != filepath.Base(name) || sealed[name] != nil {
			return fmt.Errorf("invalid checksum entry %q", rows.Text())
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if release.SHA256Hex(data) != digest {
			return fmt.Errorf("checksum does not match for %s", name)
		}
		sealed[name] = data
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, name := range []string{release.ManifestFile, release.SignatureFile, "publisher-key.pem"} {
		if _, ok := sealed[name]; !ok {
			return fmt.Errorf("missing checksum entry for %s", name)
		}
	}
	policyBytes, err := os.ReadFile(trust)
	if err != nil {
		return err
	}
	policy, err := release.DecodeTrustPolicy(policyBytes)
	if err != nil {
		return err
	}
	verified, err := release.VerifyManifest(sealed[release.ManifestFile], sealed[release.SignatureFile], policy)
	if err != nil {
		return err
	}
	if verified.Manifest.Publisher.Class != release.ClassLocalTest {
		return fmt.Errorf("expected an evaluation local-test publisher")
	}
	key, err := base64.StdEncoding.DecodeString(verified.Publisher.PublicKey)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(key))
	if err != nil {
		return err
	}
	want := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if !bytes.Equal(want, sealed["publisher-key.pem"]) {
		return fmt.Errorf("publisher-key.pem differs from the trusted evaluation publisher")
	}
	return nil
}
