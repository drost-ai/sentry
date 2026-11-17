package preview

import (
	"os"
	"strings"
	"testing"
)

// CPR-06: the support matrix covers every contract platform, keeps
// linux/arm64 unqualified, and places hosts by exact tuple only.
func TestSupportMatrix(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	m, err := LoadSupport()
	if err != nil {
		t.Fatal(err)
	}
	if m.ContractVersion != c.ContractVersion {
		t.Fatalf("matrix for contract %s, contract is %s", m.ContractVersion, c.ContractVersion)
	}
	for _, p := range c.Platforms {
		ps, ok := m.Platform(p.ID)
		if !ok || !ps.Built {
			t.Errorf("%s missing or not built", p.ID)
		}
	}
	if arm, _ := m.Platform("linux-arm64"); arm.Qualification != "none" {
		t.Fatalf("linux/arm64 is %s without a Linux host run", arm.Qualification)
	}
	for _, tu := range m.Tested {
		if _, ok := m.Levels[tu.Level]; !ok || tu.Level == LevelBuilt || tu.Level == LevelEligible {
			t.Errorf("%s: level %q", tu.ID, tu.Level)
		}
		if ps, _ := m.Platform(tu.Platform); (tu.Level == LevelBuilderQualified || tu.Level == LevelCustomerQualified) && ps.Qualification == "none" {
			t.Errorf("%s qualified on a platform the matrix lists as unqualified", tu.ID)
		}
		// Every tuple names the storage backend its run used, one the
		// contract allows on its platform.
		allowed := false
		for _, p := range c.Platforms {
			if p.ID == tu.Platform {
				for _, d := range p.StorageDrivers {
					allowed = allowed || d == tu.StorageDriver
				}
			}
		}
		if !allowed {
			t.Errorf("%s: storage driver %q is not one the contract allows on %s", tu.ID, tu.StorageDriver, tu.Platform)
		}
	}
	for _, tc := range []struct {
		name                                      string
		platform, os, docker, compose, storage, c string
		eligible                                  bool
		level, says                               string
	}{
		{"the qualified VM", "linux-amd64", "Ubuntu 22.04.3 LTS", "27.3.1", "2.24.2", "overlay2", "linux_host", true, LevelCustomerQualified, "linux-amd64/ubuntu-22.04.3/docker-27.3.1/compose-2.24.2"},
		// The same host moved to Docker's containerd image store is not the
		// tuple that was qualified (independent review of 2026-11-16.1).
		{"the qualified VM on the containerd store", "linux-amd64", "Ubuntu 22.04.3 LTS", "27.3.1", "2.24.2", "overlayfs", "linux_host", true, LevelEligible, "eligible and unqualified"},
		{"a newer Docker", "linux-amd64", "Ubuntu 22.04.3 LTS", "28.0.1", "2.24.2", "overlay2", "linux_host", true, LevelEligible, "eligible and unqualified"},
		{"another distribution", "linux-amd64", "Debian GNU/Linux 12 (bookworm)", "27.3.1", "2.24.2", "overlay2", "linux_vm", true, LevelEligible, "eligible and unqualified"},
		{"an arm64 Linux host", "linux-arm64", "Ubuntu 22.04.3 LTS", "27.3.1", "2.24.2", "overlay2", "linux_host", true, LevelEligible, "not qualified on any Linux host"},
		{"the development Mac", "linux-arm64", "Docker Desktop", "20.10.14", "2.5.0", "overlay2", "docker_desktop_vm", false, LevelDevelopmentTested, "Development evidence only"},
	} {
		h := m.ForHost(tc.platform, tc.os, tc.docker, tc.compose, tc.storage, tc.c, tc.eligible)
		if h.Level != tc.level || !strings.Contains(h.Statement, tc.says) {
			t.Errorf("%s: %+v", tc.name, h)
		}
		if tc.level == LevelEligible && h.MatchingTuple != "" {
			t.Errorf("%s matched tuple %s", tc.name, h.MatchingTuple)
		}
	}
}

// The public support matrix states exactly the data.
func TestSupportDocumentRendersMatrix(t *testing.T) {
	m, err := LoadSupport()
	if err != nil {
		t.Fatal(err)
	}
	path := repoFile(t, "docs/support-matrix.md")
	doc, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	i := strings.Index(text, SupportGeneratedBegin)
	j := strings.Index(text, SupportGeneratedEnd)
	if i < 0 || j < i {
		t.Fatalf("%s lacks the generated markers", path)
	}
	want := SupportGeneratedBegin + "\n\n" + m.RenderMarkdown() + "\n" + SupportGeneratedEnd
	got := text[i : j+len(SupportGeneratedEnd)]
	if got == want {
		return
	}
	if *update {
		if err := os.WriteFile(path, []byte(text[:i]+want+text[j+len(SupportGeneratedEnd):]), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatalf("docs/support-matrix.md generated section is stale; run go test ./internal/preview -run TestSupportDocumentRendersMatrix -update")
}
