package localctl

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/pgprofile"
	"github.com/drost-ai/sentry/internal/release"
)

func materializedTestFit(fit sizingFitCalibration) sizingFitCalibration {
	fit.BackupSourceScan = pgprofile.MaterializedBackupV1
	fit.PostgresBackupTempFileLimitBytes = pgprofile.MaterializedBackupMaxTempBytes
	fit.Fit.BackupSourceEvidenceSHA256 = strings.Repeat("7", 64)
	fit.Holdout.BackupSourceEvidenceSHA256 = strings.Repeat("8", 64)
	return fit
}

func TestSignedFitRequiresExactReleaseEvenFromSamePublisher(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	original, err := p.release()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "synthetic-publisher.key")
	if err := release.GenerateSigningKey(keyFile); err != nil {
		t.Fatal(err)
	}
	signer, err := release.LoadSigner(keyFile, "scope-test")
	if err != nil {
		t.Fatal(err)
	}
	policy := &release.TrustPolicy{Format: release.TrustPolicyFormat, Publishers: []release.TrustedPublisher{
		signer.TrustedPublisher([]string{release.ClassLocalTest}, "synthetic fixture"),
	}}
	m := *original.Verified.Manifest
	m.Publisher = release.Publisher{ID: "scope-test", Class: release.ClassLocalTest, KeyID: signer.KeyID}
	verify := func() *release.Verified {
		t.Helper()
		raw := m.Encode()
		checked, err := release.VerifyManifest(raw, signer.Sign(raw), policy)
		if err != nil {
			t.Fatal(err)
		}
		return checked
	}
	qualified, reissue := verify(), verify()
	m.Compatibility.UpgradeFrom = []string{"0.0.0-audit.dfe1392"}
	changed := verify()
	if reissue.Digest != qualified.Digest || changed.Digest == qualified.Digest {
		t.Fatal("fixture release digests do not distinguish reissue and changed envelope")
	}
	fit, _, _, _ := testSizingFit(t)
	fit.QualificationRelease = qualified.Digest
	data := renderJSON(fit)
	doc := signedSizingFit{Calibration: data, Signature: signer.Sign(append([]byte(acceptedFitSignatureDomain), data...))}
	if _, _, err := verifySignedSizingFit(doc, reissue); err != nil {
		t.Fatal("idempotent same-manifest reissue refused", err)
	}
	if _, _, err := verifySignedSizingFit(doc, changed); err == nil || !strings.Contains(err.Error(), "exact qualified release manifest") {
		t.Fatal("different manifest accepted with same runtime and publisher", err)
	}
}

func TestSignedFitBackupModeAndQualifiedEffectiveLimit(t *testing.T) {
	legacy, _, _, _ := testSizingFit(t)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	installed := &release.Verified{
		Digest: legacy.QualificationRelease, Manifest: &release.Manifest{Publisher: release.Publisher{Class: release.ClassLocalTest}},
		Publisher: release.TrustedPublisher{PublicKey: base64.StdEncoding.EncodeToString(pub)},
	}
	verify := func(fields map[string]any) error {
		t.Helper()
		raw := renderJSON(fields)
		_, _, err := verifySignedSizingFit(signedSizingFit{Calibration: raw,
			Signature: ed25519.Sign(key, append([]byte(acceptedFitSignatureDomain), raw...))}, installed)
		return err
	}
	for _, tc := range []struct {
		name         string
		base         sizingFitCalibration
		value        any
		explicit     bool
		wantAccepted bool
	}{
		{name: "legacy", base: legacy, wantAccepted: true},
		{name: "explicit ordinary", base: legacy, explicit: true, value: ordinaryFitBackupMode, wantAccepted: true},
		{name: "null", base: legacy, explicit: true},
		{name: "empty", base: legacy, explicit: true, value: ""},
		{name: "unknown", base: legacy, explicit: true, value: "unmeasured"},
		{name: "materialized without evidence", base: legacy, explicit: true, value: pgprofile.MaterializedBackupV1},
		{name: "qualified materialized", base: materializedTestFit(legacy), wantAccepted: true},
		{name: "ordinary with scratch", base: materializedTestFit(legacy), explicit: true, value: ordinaryFitBackupMode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[string]any{}
			if err := json.Unmarshal(renderJSON(tc.base), &fields); err != nil {
				t.Fatal(err)
			}
			if tc.explicit {
				fields["backup_source_scan"] = tc.value
			}
			if err := verify(fields); (err == nil) != tc.wantAccepted {
				t.Fatalf("unexpected verified result: %v", err)
			}
		})
	}
	for _, limits := range []uint64{0, 512 << 20, 4 << 30} {
		fit := materializedTestFit(legacy)
		fit.PostgresBackupTempFileLimitBytes = limits
		if _, err := fit.backupTempReserve(); err == nil {
			t.Fatal("accepted unqualified effective cap", limits)
		}
	}
	reused := materializedTestFit(legacy)
	reused.Holdout.BackupSourceEvidenceSHA256 = reused.Fit.BackupSourceEvidenceSHA256
	if _, err := reused.backupTempReserve(); err == nil {
		t.Fatal("accepted a reused backup source witness")
	}
}

func TestAcceptedFitBackupModeAndPGDATAScratchAreBound(t *testing.T) {
	legacy, ordinary, placement, now := testSizingFit(t)
	sum := strings.Repeat("1", 64)
	report := testSizingFitReport(legacy, sum, now)
	fit := materializedTestFit(legacy)
	if _, err := evaluateAcceptedSizingFit(report, ordinary, placement, fit, sum, now); !errors.Is(err, errUnmeasuredFitBackup) {
		t.Fatal("materialized fit escaped into ordinary plan", err)
	}
	materialized := ordinary
	materialized.BackupSourceScan = pgprofile.MaterializedBackupV1
	if _, err := evaluateAcceptedSizingFit(report, materialized, placement, legacy, sum, now); !errors.Is(err, errUnmeasuredFitBackup) {
		t.Fatal("ordinary fit escaped into materialized plan", err)
	}
	placement.Binding.PostgresBackupProject = "960006:1"
	placement.BindingSHA256 = sha256Hex(renderJSON(placement.Binding))
	if _, err := evaluateAcceptedSizingFit(report, materialized, placement, fit, sum, now); err == nil || !strings.Contains(err.Error(), "postgresql_data allocation") {
		t.Fatal("materialized fit did not require its PGDATA temporary reserve", err)
	}
	temp := uint64(pgprofile.MaterializedBackupTempReserveBytes)
	for i := range materialized.Targets {
		if materialized.Targets[i].Role == "postgresql_data" {
			materialized.Targets[i].RequiredBytes += temp
		}
	}
	placement.Filesystems[0].RequiredBytes += temp
	placement.Filesystems[0].AvailableBytes += temp
	placement.Filesystems[0].TotalBytes += temp
	accepted, err := evaluateAcceptedSizingFit(report, materialized, placement, fit, sum, now)
	if err != nil || accepted.Verdict != "fits" || accepted.AcceptedFit == nil {
		t.Fatal(accepted.Verdict, err)
	}
	reserves := accepted.ReferenceProvisioning.RoleReserveBytes
	if reserves["postgresql_data"] != 25+temp || reserves["backup"] != 25 ||
		accepted.Storage.CatalogBytes == nil || *accepted.Storage.CatalogBytes != 25 ||
		accepted.AcceptedFit.PostgresBackupTempReserveBytes != temp {
		t.Fatal("database scratch was not charged exactly once to PGDATA")
	}
	noHeadroom := placement
	noHeadroom.Filesystems = slices.Clone(placement.Filesystems)
	noHeadroom.Filesystems[0].AvailableBytes = placement.Filesystems[0].RequiredBytes + materialized.MinimumDeviceFreeBytes - 1
	if _, err := evaluateAcceptedSizingFit(report, materialized, noHeadroom, fit, sum, now); err == nil {
		t.Fatal("temporary reserve displaced the device headroom floor")
	}
	overflow := fit
	overflow.Domains = slices.Clone(fit.Domains)
	for i := range overflow.Domains {
		if overflow.Domains[i].Name == "catalog" {
			overflow.Domains[i].ReserveBytes = math.MaxUint64
		}
	}
	if _, _, err := measuredFitAllocation(materialized.Targets, overflow); err == nil {
		t.Fatal("accepted overflowing catalog and scratch reserve")
	}
	other := materialized
	other.ReleaseManifestSHA256 = strings.Repeat("5", 64)
	if _, err := evaluateAcceptedSizingFit(report, other, placement, fit, sum, now); err == nil || !strings.Contains(err.Error(), "exact qualified capture release") {
		t.Fatal("accepted mismatched release in reviewed plan", err)
	}
}

func TestFittedBackupSourceRechecksEffectiveRuntimeRole(t *testing.T) {
	p := &Profile{Catalog: &CatalogProfile{Backend: "postgresql", PostgreSQL: &PostgreSQLProfile{RuntimeRole: "sentry_runtime"}}}
	pg := strings.Repeat("d", 64)
	want := fmt.Sprintf("0:0\n%d|t|t|t", uint64(pgprofile.MaterializedBackupMaxTempBytes))
	for _, tc := range []struct {
		name, output string
		ok           bool
	}{
		{name: "qualified", output: want, ok: true},
		{name: "project replaced", output: "14:1\n3221225472|t|t|t"},
		{name: "tighter cap", output: "0:0\n536870912|t|t|t"},
		{name: "unlimited cap", output: "0:0\n-1|t|t|t"},
		{name: "unmeasured temp tablespace", output: "0:0\n3221225472|f|t|t"},
		{name: "unmeasured database tablespace", output: "0:0\n3221225472|t|f|t"},
		{name: "elevated runtime", output: "0:0\n3221225472|t|t|f"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			f := captureComposeEffects{active: p, review: captureReviewFiles{Plan: CapturePlan{BackupSourceScan: pgprofile.MaterializedBackupV1},
				Placement: CapturePlacement{Binding: capturePlacementBinding{PostgresBackupProject: "0:0"}}},
				probe: captureProbe{docker: func(_ context.Context, args ...string) ([]byte, error) {
					calls++
					if args[0] != "exec" || args[1] != pg || args[len(args)-1] != "sentry_runtime" {
						t.Fatalf("queried another PostgreSQL or role: %q", args[:2])
					}
					return []byte(tc.output + "\n"), nil
				}}}
			if err := f.verifyFittedBackupSource(t.Context(), pg); (err == nil) != tc.ok || calls != 1 {
				t.Fatal(tc.name, err, calls)
			}
			f.review.Plan.BackupSourceScan = ""
			if err := f.verifyFittedBackupSource(t.Context(), ""); err != nil || calls != 1 {
				t.Fatal("legacy ordinary capture changed", err, calls)
			}
		})
	}
}
