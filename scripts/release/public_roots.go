package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/drost-ai/sentry/internal/release"
)

const (
	publicRootsPath    = "etc/ssl/certs/ca-certificates.crt"
	publicRootsLicense = "licenses/mozilla-ca-roots/MPL-2.0.txt"
	publicRootsNotice  = "licenses/mozilla-ca-roots/SOURCE.txt"
	publicRootsSPDX    = "SPDXRef-Mozilla-Public-CA-Roots"
)

var (
	mozillaSourceForm = regexp.MustCompile(`^https://raw\.githubusercontent\.com/mozilla-firefox/firefox/[a-f0-9]{40}/security/nss/lib/ckfw/builtins/certdata\.txt$`)
	publicRootsDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type publicRootsInventory struct {
	PublishedOn   string `json:"published_on"`
	Download      string `json:"download"`
	SHA256        string `json:"sha256"`
	Certificates  int    `json:"certificates"`
	Source        string `json:"source_form"`
	SourceSHA256  string `json:"source_form_sha256"`
	License       string `json:"license"`
	LicenseSHA256 string `json:"license_sha256"`
}

func loadPublicRoots(root string, inv publicRootsInventory) ([]release.File, error) {
	if _, err := time.Parse(time.DateOnly, inv.PublishedOn); err != nil ||
		inv.Download != "https://curl.se/ca/cacert-"+inv.PublishedOn+".pem" ||
		inv.Certificates <= 0 || inv.License != "MPL-2.0" || !mozillaSourceForm.MatchString(inv.Source) || !publicRootsDigest.MatchString(inv.SourceSHA256) {
		return nil, fmt.Errorf("invalid reviewed Mozilla CA inventory")
	}
	dir := filepath.Join(root, "deploy", "dependencies", "mozilla-ca-roots")
	bundle, err := readPinnedPublicRootsFile(dir, "cacert.crt", inv.SHA256)
	if err != nil {
		return nil, err
	}
	license, err := readPinnedPublicRootsFile(dir, "MPL-2.0.txt", inv.LicenseSHA256)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]bool)
	for rest := bundle; ; {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		cert, err := x509.ParseCertificate(block.Bytes)
		key := sha(block.Bytes)
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 || err != nil || !cert.IsCA || seen[key] {
			return nil, fmt.Errorf("invalid or duplicate Mozilla public root certificates")
		}
		seen[key] = true
	}
	if len(seen) != inv.Certificates {
		return nil, fmt.Errorf("Mozilla CA bundle has %d roots, inventory requires %d", len(seen), inv.Certificates)
	}
	notice := fmt.Sprintf("Mozilla public CA certificate data (MPL-2.0)\n\n"+
		"The unmodified server-auth PEM extract and its SHA-256 are available at:\n%s\n%s.sha256\n"+
		"Extract SHA-256: %s\n\n"+
		"The corresponding MPL-2.0 source form (Mozilla NSS certdata.txt) is available at:\n%s\n"+
		"Source SHA-256: %s\n\nSee MPL-2.0.txt in this directory.\n",
		inv.Download, inv.Download, inv.SHA256, inv.Source, inv.SourceSHA256)
	return []release.File{
		{Path: publicRootsPath, Mode: 0o644, Data: bundle},
		{Path: publicRootsLicense, Mode: 0o644, Data: license},
		{Path: publicRootsNotice, Mode: 0o644, Data: []byte(notice)},
	}, nil
}

func readPinnedPublicRootsFile(dir, name, digest string) ([]byte, error) {
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("Mozilla CA asset %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("Mozilla CA asset %s must be a regular source file", name)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("Mozilla CA asset %s: %w", name, err)
	}
	if len(data) == 0 || sha(data) != digest {
		return nil, fmt.Errorf("Mozilla CA asset %s does not match the reviewed inventory", name)
	}
	return data, nil
}

func publicRootsPackage(inv publicRootsInventory) spdxPackage {
	return spdxPackage{
		SPDXID: publicRootsSPDX, Name: "Mozilla public CA roots (curl PEM extract)", VersionInfo: inv.PublishedOn,
		Supplier: "NOASSERTION", DownloadLocation: inv.Download, LicenseConcluded: inv.License,
		LicenseDeclared: inv.License, Checksums: []spdxChecksum{{Algorithm: "SHA256", Value: inv.SHA256}},
		CopyrightText: "NOASSERTION",
	}
}
