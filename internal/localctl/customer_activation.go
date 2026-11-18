package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/drost-ai/sentry/internal/discovery"
	"github.com/drost-ai/sentry/internal/platform/sizing"
	"github.com/drost-ai/sentry/internal/preview"
)

type ObservationReportInputs struct {
	ReviewPath    string
	InventoryPath string
}

// ObservationReport reads the actual installation's private collector store.
// Mount locations may differ from the collector container's. The scope
// and logical plan identity stay bound to the generated gateway config.
func ObservationReport(ctx context.Context, p *Profile, inputs ObservationReportInputs, now time.Time) (sizing.Report, error) {
	if !p.observing() {
		return sizing.Report{}, errors.New("this installation is not observing")
	}
	if err := p.checkActivationBinding(); err != nil {
		return sizing.Report{}, err
	}
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return sizing.Report{}, err
	}
	if cp.NextObservationStart != 0 {
		return sizing.Report{}, errors.New("complete the reviewed observation renewal before reporting")
	}
	owned, err := LoadOwned(p)
	if err != nil || owned.Activation != ActivationObserving || owned.ProfileDigest != p.Digest() {
		return sizing.Report{}, errors.New("prepare this observation profile before using its sizing store")
	}
	plan, err := p.observationCollectionPlan()
	if err != nil {
		return sizing.Report{}, err
	}
	installed, err := os.ReadFile(p.Layout().observationPlan())
	if err != nil || !bytes.Equal(installed, renderJSON(plan)) {
		return sizing.Report{}, errors.New("installed observation plan differs from the profile")
	}
	plan.Sources[0].Directory = p.Layout().observationMinutes()
	review, err := sizing.LoadReview(inputs.ReviewPath, plan)
	if err != nil {
		return sizing.Report{}, err
	}
	inventory, err := sizing.LoadStorageInventory(inputs.InventoryPath, plan)
	if err != nil {
		return sizing.Report{}, err
	}
	return sizing.BuildReport(ctx, p.sizingStore(), plan, review, now, inventory)
}

// AuthorizeActivation checks a reviewed report against the installation's
// current observations. The installed G-10 calibration produces planning
// scenarios and negative rate screens. It supplies no supported fits.
func AuthorizeActivation(ctx context.Context, p *Profile, reviewed *Plan, reportPath string,
	inputs ObservationReportInputs, confirm string) error {
	if confirm != p.Installation {
		return errors.New("activation requires explicit confirmation of the installation name")
	}
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return err
	}
	defer unlock()
	if err := p.refuseUnresolvedCaptureCheckpoint(); err != nil {
		return err
	}
	if !p.observing() {
		return errors.New("this installation is not observing")
	}
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return err
	}
	plan, err := requireCustomerPlan(p, reviewed, cp)
	if err != nil {
		return err
	}
	if plan.Activation != ActivationObserving || cp.PlanDigest != plan.Digest ||
		(cp.Phase != PhasePrepared && cp.Phase != PhaseCutover) {
		return errors.New("activation requires a prepared installation and its current reviewed observing plan")
	}
	report, err := readActivationReport(reportPath)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if report.GeneratedAt.IsZero() || report.GeneratedAt.After(now) || now.Sub(report.GeneratedAt) > 24*time.Hour {
		return errors.New("activation sizing report is stale or has an invalid generation time")
	}
	checked, err := ObservationReport(ctx, p, inputs, report.GeneratedAt)
	if err != nil {
		return fmt.Errorf("recompute the submitted sizing report: %w", err)
	}
	if !bytes.Equal(renderJSON(report), renderJSON(checked)) {
		return errors.New("submitted sizing report differs from current stored observations and review inputs")
	}
	if checked.Envelope == nil || checked.CompleteRepresentativeDays < 7 {
		return errors.New("activation requires seven complete reviewed representative UTC days with known timing")
	}
	if err := requireFreshObservations(checked, now); err != nil {
		return err
	}
	if checked.Verdict != "fits" {
		return fmt.Errorf("activation refused: no supported fit from current calibration (%s)", checked.Verdict)
	}
	if err := p.verifyActivationHost(ctx, checked); err != nil {
		return err
	}
	return errors.New("activation refused: the installed release has no approved capture transition")
}

func requireFreshObservations(report sizing.Report, now time.Time) error {
	var lastComplete time.Time
	for _, day := range report.Days {
		if day.Representative && day.Complete {
			at, err := time.Parse(time.DateOnly, day.Date)
			if err != nil {
				return errors.New("invalid representative UTC day")
			}
			if end := at.Add(24 * time.Hour); end.After(lastComplete) {
				lastComplete = end
			}
		}
	}
	if lastComplete.IsZero() || now.Sub(lastComplete) > 48*time.Hour ||
		report.LatestSnapshotUnix == 0 || now.Sub(time.Unix(report.LatestSnapshotUnix, 0)) > 48*time.Hour {
		return errors.New("stored observations are stale; review a new observation window and recent representative days")
	}
	return nil
}

func readActivationReport(path string) (sizing.Report, error) {
	const limit = 1 << 20 // customer Compose installs have one gateway scope
	var out sizing.Report
	f, err := os.Open(path)
	if err != nil {
		return out, errors.New("read the reviewed sizing report")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(raw) > limit {
		return out, errors.New("sizing report is unreadable or exceeds the installed report bound")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&out) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF || out.Format != sizing.ReportFormat {
		return out, errors.New("invalid reviewed sizing report")
	}
	return out, nil
}

func (p *Profile) verifyActivationHost(ctx context.Context, report sizing.Report) error {
	if err := p.verifyObservationProcesses(ctx); err != nil {
		return fmt.Errorf("verify the live observing installation before activation: %w", err)
	}
	eligibility, err := discovery.HostEligibility(ctx)
	if err != nil || eligibility.Status != discovery.StatusEligibleUnqualified || eligibility.Support == nil ||
		eligibility.Support.Level != preview.LevelCustomerQualified {
		return errors.New("activation requires a verified host with customer-qualified support")
	}
	if p.ReferenceProfile == "" || p.ReferenceProfile != report.Calibration.ReferenceProfile ||
		report.Storage.CatalogBytes == nil || report.Storage.WALBytes == nil || report.Storage.ArchiveBytes == nil {
		return errors.New("activation requires the reviewed profile and complete fitted storage amounts")
	}
	inventory, err := CustomerStorageInventory(ctx, p, StorageInventoryOptions{RequiredBytes: map[string]uint64{
		"postgresql_data": *report.Storage.CatalogBytes, "postgresql_wal": *report.Storage.WALBytes, "archive": *report.Storage.ArchiveBytes,
	}})
	if err != nil || inventory.Status != "measured" {
		return errors.New("activation requires measured live storage for the fitted configuration")
	}
	return nil
}
