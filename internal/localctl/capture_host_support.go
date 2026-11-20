package localctl

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/discovery"
	"github.com/drost-ai/sentry/internal/preview"
	"github.com/drost-ai/sentry/internal/refprofile"
	"github.com/drost-ai/sentry/internal/release"
)

const captureHostDecisionFormat = "drost.sentry.capture-host-support.v1"
const captureHostLeadFormat = "drost.sentry.capture-host-support-lead.v1"
const captureHostOperationFormat = "drost.sentry.capture-host-support-operations.v1"

type signedCaptureHostSupport struct {
	Decision   []byte `json:"decision"`
	Signature  []byte `json:"signature"`
	Lead       []byte `json:"lead_acceptance"`
	Operations []byte `json:"qualifying_operations"`
}

type captureHostSupportTuple struct {
	OperatingSystem string `json:"operating_system"`
	Kernel          string `json:"kernel"`
	Architecture    string `json:"architecture"`
	HostClass       string `json:"host_class"`
	Docker          string `json:"docker"`
	Compose         string `json:"compose"`
	StorageDriver   string `json:"storage_driver"`
	ImageStore      string `json:"image_store"`
	CgroupVersion   string `json:"cgroup_version"`
	CgroupDriver    string `json:"cgroup_driver"`
	PreviewContract string `json:"preview_contract"`
}

type captureHostSupportDecision struct {
	Format                  string                  `json:"format"`
	Scope                   string                  `json:"scope"`
	Source                  string                  `json:"payload_commit"`
	Version                 string                  `json:"release_version"`
	RuntimeImage            string                  `json:"runtime_image_manifest"`
	EdgeImage               string                  `json:"edge_image_manifest"`
	PostgresImage           string                  `json:"postgres_image_manifest"`
	ReferenceProfile        string                  `json:"reference_profile"`
	InstallationAdapter     string                  `json:"installation_adapter"`
	ApplicationAdapter      string                  `json:"application_adapter"`
	ArchiveAdapter          string                  `json:"archive_adapter"`
	Host                    captureHostSupportTuple `json:"host"`
	LeadAcceptanceSHA256    string                  `json:"lead_acceptance_sha256"`
	OperationEvidenceSHA256 string                  `json:"operation_evidence_sha256"`
	ExpiresAt               time.Time               `json:"expires_at"`
}

type captureHostLeadEvidence struct {
	Format                  string    `json:"format"`
	Disposition             string    `json:"disposition"`
	Scope                   string    `json:"scope"`
	Source                  string    `json:"payload_commit"`
	HostSHA256              string    `json:"host_sha256"`
	OperationEvidenceSHA256 string    `json:"operation_evidence_sha256"`
	ReviewedAt              time.Time `json:"reviewed_at"`
	Reviewer                string    `json:"reviewer"`
}

type captureHostOperationEvidence struct {
	Format           string    `json:"format"`
	Source           string    `json:"payload_commit"`
	HostSHA256       string    `json:"host_sha256"`
	InstallerSHA256  string    `json:"installation_receipt_sha256"`
	OperationSHA256  string    `json:"operation_receipt_sha256"`
	RecoverySHA256   string    `json:"recovery_receipt_sha256"`
	IndependentlyRun bool      `json:"independently_operated"`
	CompletedAt      time.Time `json:"completed_at"`
	Operator         string    `json:"independent_operator"`
}

type verifiedCaptureHostSupport struct {
	Document signedCaptureHostSupport
	Decision captureHostSupportDecision
	Digest   string
	HostID   string
	Reviewed time.Time
}

func readCaptureHostSupport(p *Profile, path string) (*verifiedCaptureHostSupport, error) {
	if path == "" {
		return nil, nil
	}
	doc, err := readPlacementDocument[signedCaptureHostSupport](path)
	if err != nil {
		return nil, fmt.Errorf("read signed capture host-support decision: %w", err)
	}
	return verifyCaptureHostSupport(p, doc)
}

func verifyCaptureHostSupport(p *Profile, doc signedCaptureHostSupport) (*verifiedCaptureHostSupport, error) {
	r, err := p.release()
	if err != nil {
		return nil, err
	}
	_, postgres, err := p.dependencyImage("postgresql")
	if err != nil {
		return nil, err
	}
	a := ""
	if p.Archive != nil {
		a = p.Archive.Adapter
	}
	return verifyHostSupportEnvelope(doc, r.Verified, r.Runtime.Image.ManifestDigest, r.Edge.Image.ManifestDigest,
		postgres.ManifestDigest, p.ReferenceProfile, p.Customer.Adapter, a)
}

func verifyHostSupportEnvelope(doc signedCaptureHostSupport, installed *release.Verified, runtime, edge, postgres, profile, appAdapter, archive string) (*verifiedCaptureHostSupport, error) {
	pub, err := base64.StdEncoding.DecodeString(installed.Publisher.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize || len(doc.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(pub, append([]byte(captureHostDecisionFormat+"\x00"), doc.Decision...), doc.Signature) {
		return nil, errors.New("host-support decision does not match the trusted release publisher")
	}
	const documentBound = 32 << 10
	if len(doc.Decision) > documentBound || len(doc.Lead) > documentBound || len(doc.Operations) > documentBound {
		return nil, errors.New("host-support decision exceeds its evidence bounds")
	}
	d, err := decodePlacementDocument[captureHostSupportDecision](bytes.NewReader(doc.Decision))
	if err != nil {
		return nil, err
	}
	class := installed.Manifest.Publisher.Class
	if d.Format != captureHostDecisionFormat ||
		!(d.Scope == "customer" && class == release.ClassOfficial || d.Scope == "development" && class == release.ClassLocalTest) ||
		d.Source != installed.Manifest.Source.Commit || d.Version != installed.Manifest.Version ||
		d.RuntimeImage != runtime || d.EdgeImage != edge || d.PostgresImage != postgres ||
		!isImageDigest(runtime) || !isImageDigest(edge) || !isImageDigest(postgres) ||
		d.ReferenceProfile != profile || profile != refprofile.Name ||
		d.InstallationAdapter != "docker-compose" || d.ApplicationAdapter != appAdapter || appAdapter == "" ||
		d.ArchiveAdapter != archive || archive != "local" || !d.Host.complete() {
		return nil, errors.New("host-support decision has a different release, runtime, profile or host scope")
	}
	if !captureDigest(d.LeadAcceptanceSHA256) || sha256Hex(doc.Lead) != d.LeadAcceptanceSHA256 ||
		!captureDigest(d.OperationEvidenceSHA256) || sha256Hex(doc.Operations) != d.OperationEvidenceSHA256 {
		return nil, errors.New("host-support decision is missing its independently reviewed evidence")
	}
	lead, err := decodePlacementDocument[captureHostLeadEvidence](bytes.NewReader(doc.Lead))
	if err != nil {
		return nil, err
	}
	runs, err := decodePlacementDocument[captureHostOperationEvidence](bytes.NewReader(doc.Operations))
	if err != nil {
		return nil, err
	}
	host := sha256Hex(renderJSON(d.Host))
	if lead.Format != captureHostLeadFormat || lead.Disposition != "accepted" || lead.Scope != d.Scope ||
		lead.Source != d.Source || lead.HostSHA256 != host || lead.OperationEvidenceSHA256 != d.OperationEvidenceSHA256 ||
		lead.ReviewedAt.IsZero() || !d.ExpiresAt.After(lead.ReviewedAt) ||
		runs.Format != captureHostOperationFormat || runs.Source != d.Source || runs.HostSHA256 != host ||
		!runs.IndependentlyRun || !contract.ValidName(lead.Reviewer) || !contract.ValidName(runs.Operator) ||
		lead.Reviewer == runs.Operator || runs.CompletedAt.IsZero() || runs.CompletedAt.After(lead.ReviewedAt) ||
		!captureDigest(runs.InstallerSHA256) || !captureDigest(runs.OperationSHA256) || !captureDigest(runs.RecoverySHA256) ||
		runs.InstallerSHA256 == runs.OperationSHA256 || runs.InstallerSHA256 == runs.RecoverySHA256 ||
		runs.OperationSHA256 == runs.RecoverySHA256 {
		return nil, errors.New("host-support decision lacks distinct independent installation, operation and recovery acceptance")
	}
	return &verifiedCaptureHostSupport{Document: doc, Decision: d, Digest: sha256Hex(doc.Decision),
		HostID: "reviewed-" + host, Reviewed: lead.ReviewedAt}, nil
}

func (h captureHostSupportTuple) complete() bool {
	return h.OperatingSystem != "" && h.Kernel != "" && h.Architecture == "amd64" &&
		(h.HostClass == "linux_host" || h.HostClass == "linux_vm") &&
		h.Docker != "" && h.Compose != "" && h.CgroupVersion == "2" && h.CgroupDriver == "systemd" &&
		h.PreviewContract != "" &&
		(h.StorageDriver == "overlay2" && h.ImageStore == "classic" ||
			h.StorageDriver == "overlayfs" && h.ImageStore == captureContainerdStore)
}

func checkCaptureHostDecision(signed *verifiedCaptureHostSupport, report *discovery.Report, engine captureEngine, now time.Time) (string, string, error) {
	if report == nil || report.Eligibility.Status != discovery.StatusEligibleUnqualified {
		return "", "", errors.New("capture requires a live host eligible under the preview contract")
	}
	if signed == nil {
		support := report.Eligibility.Support
		if support == nil || support.Level != preview.LevelCustomerQualified || support.MatchingTuple == "" {
			return "", "", errors.New("capture target lacks an exact customer-qualified host tuple")
		}
		return support.MatchingTuple, "", nil
	}
	measured := captureHostSupportTuple{
		OperatingSystem: report.Host.OperatingSys, Kernel: report.Host.Kernel, Architecture: report.Host.Arch,
		HostClass: report.Host.HostClass, Docker: report.Host.DockerVersion, Compose: report.Host.ComposeVersion,
		StorageDriver: engine.Driver, ImageStore: engine.imageStore, CgroupVersion: engine.CgroupVersion,
		CgroupDriver: engine.CgroupDriver, PreviewContract: report.Eligibility.ContractVersion,
	}
	if signed.Reviewed.After(now) || !now.Before(signed.Decision.ExpiresAt) || measured != signed.Decision.Host {
		return "", "", errors.New("live host or time is outside the signed capture host-support decision")
	}
	return signed.HostID, signed.Digest, nil
}
