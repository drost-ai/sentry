package localctl

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPinnedPlatformExecutesReviewedBytesAcrossBuildReplacement(t *testing.T) {
	p := upgradeTestProfile(t)
	if err := os.MkdirAll(p.Bins(), 0700); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(p.Bins(), "sentry-platform")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nprintf reviewed"), 0700); err != nil {
		t.Fatal(err)
	}
	expected, err := fileDigest(binary)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := p.pinPlatform(expected)
	if err != nil {
		t.Fatal(err)
	}
	next := binary + ".next"
	if err := os.WriteFile(next, []byte("#!/bin/sh\nprintf UNREVIEWED"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, binary); err != nil {
		t.Fatal(err)
	}
	again, err := p.pinPlatform(expected)
	if err != nil || again != pinned {
		t.Fatal(again, err)
	}
	b, err := exec.Command(pinned).Output()
	if err != nil || string(b) != "reviewed" {
		t.Fatal("unreviewed replacement executed", string(b), err)
	}
	// A mismatched copy must not publish a runnable candidate under the digest.
	bad := expected[:63] + map[bool]string{true: "1", false: "0"}[expected[63] == '0']
	if _, err := p.pinPlatform(bad); err == nil {
		t.Fatal("unreviewed bytes accepted")
	}
	if _, err := os.Stat(filepath.Join(p.Layout().Root, "upgrade-artifacts", bad, "sentry-platform")); !os.IsNotExist(err) {
		t.Fatal("failed digest published an artifact", err)
	}
}
