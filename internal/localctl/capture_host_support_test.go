package localctl

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/discovery"
	"github.com/drost-ai/sentry/internal/preview"
	"github.com/drost-ai/sentry/internal/refprofile"
	"github.com/drost-ai/sentry/internal/release"
)

func TestCaptureHostSupportRequiresSeparateScopedEvidence(t *testing.T) {
	now := time.Date(2026, 11, 20, 22, 0, 0, 0, time.UTC)
	pin := func(s string) string { return strings.Repeat(s, 64) }
	source := strings.Repeat("a", 40)
	runtime, edge, postgres := "sha256:"+pin("b"), "sha256:"+pin("c"), "sha256:"+pin("d")
	tuple := captureHostSupportTuple{OperatingSystem: "Ubuntu 26.04 LTS", Kernel: "7.0.0-15-generic",
		Architecture: "amd64", HostClass: "linux_vm", Docker: "29.1.3", Compose: "2.40.3+ds1-0ubuntu1",
		StorageDriver: "overlayfs", ImageStore: captureContainerdStore, CgroupVersion: "2",
		CgroupDriver: "systemd", PreviewContract: "test-contract"}
	host := sha256Hex(renderJSON(tuple))
	d := captureHostSupportDecision{Format: captureHostDecisionFormat, Scope: "development",
		Source: source, Version: "0.5.0-rc.1", RuntimeImage: runtime, EdgeImage: edge, PostgresImage: postgres,
		ReferenceProfile: refprofile.Name, InstallationAdapter: "docker-compose", ApplicationAdapter: "gitea@1",
		ArchiveAdapter: "local", Host: tuple, ExpiresAt: now.Add(time.Hour)}
	runs := captureHostOperationEvidence{Format: captureHostOperationFormat, Source: source, HostSHA256: host,
		InstallerSHA256: pin("1"), OperationSHA256: pin("2"), RecoverySHA256: pin("3"), IndependentlyRun: true, Operator: "independent-operator", CompletedAt: now.Add(-time.Hour)}
	lead := captureHostLeadEvidence{Format: captureHostLeadFormat, Disposition: "accepted", Scope: d.Scope, Source: source,
		HostSHA256: host, Reviewer: "release-lead", ReviewedAt: now.Add(-time.Minute)}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	installed := &release.Verified{Manifest: &release.Manifest{Version: d.Version, Source: release.Source{Commit: source},
		Publisher: release.Publisher{Class: release.ClassLocalTest}},
		Publisher: release.TrustedPublisher{PublicKey: base64.StdEncoding.EncodeToString(pub)}}
	sign := func(decision captureHostSupportDecision, l captureHostLeadEvidence, r captureHostOperationEvidence) signedCaptureHostSupport {
		operation := renderJSON(r)
		decision.OperationEvidenceSHA256, l.OperationEvidenceSHA256 = sha256Hex(operation), sha256Hex(operation)
		acceptance := renderJSON(l)
		decision.LeadAcceptanceSHA256 = sha256Hex(acceptance)
		data := renderJSON(decision)
		return signedCaptureHostSupport{Decision: data,
			Signature: ed25519.Sign(key, append([]byte(captureHostDecisionFormat+"\x00"), data...)), Lead: acceptance, Operations: operation}
	}
	verify := func(doc signedCaptureHostSupport) (*verifiedCaptureHostSupport, error) {
		return verifyHostSupportEnvelope(doc, installed, runtime, edge, postgres, refprofile.Name, "gitea@1", "local")
	}
	doc := sign(d, lead, runs)
	approved, err := verify(doc)
	if err != nil {
		t.Fatal(err)
	}
	report := &discovery.Report{Host: discovery.Host{OperatingSys: tuple.OperatingSystem, Kernel: tuple.Kernel,
		Arch: tuple.Architecture, HostClass: tuple.HostClass, DockerVersion: tuple.Docker, ComposeVersion: tuple.Compose},
		Eligibility: discovery.Eligibility{Status: discovery.StatusEligibleUnqualified, ContractVersion: tuple.PreviewContract,
			Support: &preview.HostSupport{Level: preview.LevelEligible}}}
	engine := captureEngine{Driver: tuple.StorageDriver, CgroupDriver: tuple.CgroupDriver, CgroupVersion: tuple.CgroupVersion,
		imageStore: tuple.ImageStore}
	if _, _, err := checkCaptureHostDecision(nil, report, engine, now); err == nil {
		t.Fatal("eligible environment gained support without its separate decision")
	}
	id, digest, err := checkCaptureHostDecision(approved, report, engine, now)
	if err != nil || id != "reviewed-"+host || digest != sha256Hex(doc.Decision) ||
		report.Eligibility.Support.Level != preview.LevelEligible {
		t.Fatalf("signed scope was rejected or altered default discovery: %s %s %v", id, digest, err)
	}
	if _, _, err := checkCaptureHostDecision(approved, report, engine, d.ExpiresAt); err == nil {
		t.Fatal("expired support decision qualified the host")
	}
	changed := *report
	changed.Host.ComposeVersion = "2.40.3"
	if _, _, err := checkCaptureHostDecision(approved, &changed, engine, now); err == nil {
		t.Fatal("different Compose package suffix inherited qualification")
	}
	changed = *report
	changed.Eligibility.Status = discovery.StatusDevelopmentOnly
	if _, _, err := checkCaptureHostDecision(approved, &changed, engine, now); err == nil {
		t.Fatal("signed decision bypassed base host eligibility")
	}
	changed = *report
	changed.Eligibility.Support = &preview.HostSupport{Level: preview.LevelCustomerQualified, MatchingTuple: "already-supported"}
	if match, pin, err := checkCaptureHostDecision(nil, &changed, engine, now); err != nil || match != "already-supported" || pin != "" {
		t.Fatalf("ordinary embedded support regressed: %s %s %v", match, pin, err)
	}

	reject := func(doc signedCaptureHostSupport) {
		t.Helper()
		if _, err := verify(doc); err == nil {
			t.Fatal("unreviewed host decision qualified")
		}
	}
	tampered := doc
	tampered.Lead = []byte("{}")
	reject(tampered)
	tampered = doc
	tampered.Operations = nil
	reject(tampered)
	unreviewed := lead
	unreviewed.Disposition = "candidate"
	reject(sign(d, unreviewed, runs))
	missing := runs
	missing.RecoverySHA256 = missing.OperationSHA256
	reject(sign(d, lead, missing))
	nonindependent := runs
	nonindependent.IndependentlyRun = false
	reject(sign(d, lead, nonindependent))
	sameOperator := runs
	sameOperator.Operator = lead.Reviewer
	reject(sign(d, lead, sameOperator))
	different := d
	different.RuntimeImage = "sha256:" + pin("9")
	reject(sign(different, lead, runs))
	different = d
	different.ApplicationAdapter = "other@1"
	reject(sign(different, lead, runs))
	official := d
	official.Scope = "customer"
	officialLead := lead
	officialLead.Scope = "customer"
	reject(sign(official, officialLead, runs))
}
