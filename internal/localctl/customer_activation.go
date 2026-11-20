package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	sizing "github.com/drost-ai/sentry/internal/platform/sizing/contract"
)

type ObservationReportInputs struct {
	ReviewPath           string
	AcceptedFitPath      string
	HostSupportPath      string
	WorkloadEvidencePath string
	ObservingPlan        *Plan
	InventoryPath        string
	CapturePlanPath      string
	CapturePlacementPath string
	Progress             io.Writer
	reportRunner         func(context.Context, *Profile, sizing.ReportRequest) (sizing.Report, error)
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
	review, err := readSizingInput(inputs.ReviewPath)
	if err != nil {
		return sizing.Report{}, fmt.Errorf("read sizing review: %w", err)
	}
	request := sizing.ReportRequest{Plan: plan, Review: review, GeneratedAt: now.UTC()}
	if inputs.InventoryPath != "" {
		request.Inventory, err = readSizingInput(inputs.InventoryPath)
		if err != nil {
			return sizing.Report{}, errors.New("read storage inventory")
		}
	}
	run := inputs.reportRunner
	if run == nil {
		run = runObservationReport
	}
	report, err := run(ctx, p, request)
	if err != nil || inputs.AcceptedFitPath == "" {
		return report, err
	}
	return applyAcceptedSizingFit(ctx, p, inputs, report, now)
}

// AuthorizeActivation checks a reviewed report against the installation's
// current observations before starting or reopening the reviewed operation.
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
	current, err := loadCaptureTransition(p.Layout(), p.Installation)
	if err != nil {
		return err
	}
	out := inputs.Progress
	if out == nil {
		out = io.Discard
	}
	if current != nil && current.Phase == captureConfirmed {
		published, err := capturePosturePublished(p)
		if err != nil || published {
			return err
		}
		f, err := loadCaptureComposeEffects(p, *current, out)
		if err != nil {
			return err
		}
		return finishCapturePublication(ctx, p, *current, f, func() error { return f.publishPosture(f.active) })
	}

	if current != nil && current.Phase == captureRollback {
		return errors.New("capture rollback is pending; repeat capture-rollback with the reviewed profile")
	}
	if current != nil && current.Phase != captureRolledBack {
		if inputs.CapturePlanPath == "" || inputs.CapturePlacementPath == "" {
			return errors.New("capture checkpoint requires its exact reviewed report, capture plan, and placement receipt")
		}
		report, err := readActivationReport(reportPath)
		if err != nil {
			return err
		}
		target, err := ReadCapturePlan(inputs.CapturePlanPath)
		if err != nil {
			return err
		}
		placement, err := ReadCapturePlacement(inputs.CapturePlacementPath)
		if err != nil {
			return err
		}
		if report.Verdict != "fits" || sha256Hex(renderJSON(report)) != current.ReportSHA256 ||
			target.Digest != current.Binding.PlanSHA256 || placement.BindingSHA256 != current.BindingSHA256 {
			return errors.New("an unfinished capture attempt requires its exact approved review")
		}
		retained, err := loadCaptureComposeEffects(p, *current, out)
		if err != nil {
			return err
		}
		if inputs.HostSupportPath != "" {
			decision, err := readCaptureHostSupport(p, inputs.HostSupportPath)
			if err != nil || decision.Digest != current.Binding.HostSupportSHA256 {
				return errors.Join(errors.New("resume requires the retained host-support decision"), err)
			}
		}
		intent := *current
		intent.Phase = captureStageIntent
		if err := executeCaptureTransition(ctx, p.Layout(), intent, false, retained); err != nil {
			return err
		}
		return confirmAndPublishCapture(ctx, p, retained)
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
	inputs.ObservingPlan = plan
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
	if checked.Verdict != "fits" || checked.AcceptedFit == nil {
		return fmt.Errorf("activation refused: no supported fit from current calibration (%s)", checked.Verdict)
	}
	if inputs.CapturePlanPath == "" || inputs.CapturePlacementPath == "" {
		return errors.New("activation requires the reviewed -capture-plan and -recheck placement receipt")
	}
	target, err := ReadCapturePlan(inputs.CapturePlanPath)
	if err != nil {
		return err
	}
	if _, err := validateCapturePlan(p, reviewed, target); err != nil {
		return err
	}
	placement, err := ReadCapturePlacement(inputs.CapturePlacementPath)
	if err != nil {
		return err
	}
	hostSupport, err := readCaptureHostSupport(p, inputs.HostSupportPath)
	if err != nil {
		return err
	}
	if err := p.verifyActivationHost(ctx, checked, placement, hostSupport); err != nil {
		return err
	}
	if err := verifyFittedCaptureBytes(target, checked); err != nil {
		return err
	}
	evidenceSHA := checked.Calibration.EvidenceSHA256
	c := captureTransition{Format: captureTransitionFormat, Installation: p.Installation, Phase: captureStageIntent,
		Binding: placement.Binding, BindingSHA256: placement.BindingSHA256, ReportSHA256: sha256Hex(renderJSON(checked)),
		ReviewSHA256: evidenceSHA, ProfileSHA256: p.Digest(), ObservationStart: p.observationStart,
		ObservationStore: p.observationStore}
	if err := c.validate(p.Installation); err != nil {
		return err
	}
	files := captureReviewFiles{Plan: target, Placement: placement}
	if hostSupport != nil {
		files.HostSupport = &hostSupport.Document
	}
	f, err := newCaptureComposeEffects(p, c, files, out)
	if err != nil {
		return err
	}
	dir, err := captureAttemptDir(p.Layout(), c)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "review.json")
	if err := writeFile(path, renderJSON(files), 0600, false); errors.Is(err, os.ErrExist) {
		prior, readErr := readPlacementDocument[captureReviewFiles](path)
		if readErr != nil || !bytes.Equal(renderJSON(prior), renderJSON(files)) {
			return errors.New("retained capture approval changed")
		}
	} else if err != nil {
		return err
	}
	if err := executeCaptureTransition(ctx, p.Layout(), c, false, f); err != nil {
		return err
	}
	return confirmAndPublishCapture(ctx, p, f)
}

func confirmAndPublishCapture(ctx context.Context, p *Profile, effects *captureComposeEffects) error {
	c, err := loadCaptureTransition(p.Layout(), p.Installation)
	if err != nil {
		return err
	}
	if c == nil || c.Phase != captureConfirmed {
		return errors.New("active metadata publication requires a confirmed capture checkpoint")
	}
	return finishCapturePublication(ctx, p, *c, effects, func() error { return effects.publishPosture(effects.active) })
}

func finishCapturePublication(ctx context.Context, p *Profile, c captureTransition, effects captureTransitionEffects, publish func() error) error {
	published, err := capturePosturePublished(p)
	if err != nil || published {
		return err
	}
	if c.Phase != captureConfirmed {
		return errors.New("active metadata publication requires a confirmed capture checkpoint")
	}
	c.Phase = captureStageIntent
	if err := executeCaptureTransition(ctx, p.Layout(), c, false, effects); err != nil {
		return err
	}
	return publish()
}

func verifyFittedCaptureBytes(plan CapturePlan, report sizing.Report) error {
	provisioning := report.ReferenceProvisioning
	if plan.MinimumDeviceFreeBytes == 0 ||
		provisioning.MinimumDeviceFreeBytes != nil && plan.MinimumDeviceFreeBytes < *provisioning.MinimumDeviceFreeBytes {
		return errors.New("reviewed per-device headroom is below the accepted customer floor")
	}
	if plan.PhysicalAllocation == nil || provisioning.PhysicalAllocation == nil {
		return errors.New("accepted fit requires the measured physical device layout in the capture plan")
	}
	reviewed, err := validateCaptureAllocations(plan.Targets, captureDirectReserves(plan.Targets), plan.PhysicalAllocation)
	if err != nil {
		return err
	}
	fitted, err := validateCaptureAllocations(plan.Targets, provisioning.RoleReserveBytes, provisioning.PhysicalAllocation)
	if err != nil {
		return fmt.Errorf("accepted fit physical role budget: %w", err)
	}
	if !bytes.Equal(renderJSON(reviewed.DeviceGroups), renderJSON(fitted.DeviceGroups)) ||
		len(reviewed.Groups) != len(fitted.Groups) {
		return errors.New("capture layout or shared allocation groups differ from the accepted fit")
	}
	fittedBytes := map[string]*uint64{
		"postgresql_data": report.Storage.CatalogBytes, "postgresql_wal": report.Storage.WALBytes,
		"archive": report.Storage.ArchiveBytes,
	}
	for i, required := range fitted.Groups {
		group := reviewed.Groups[i]
		if !slices.Equal(group.Roles, required.Roles) || group.ReserveBytes < required.ReserveBytes {
			return fmt.Errorf("reviewed shared reserve for %s differs from the accepted fit", strings.Join(required.Roles, ", "))
		}
		var known uint64
		for _, role := range group.Roles {
			if size := fittedBytes[role]; size != nil {
				if *size > math.MaxUint64-known {
					return errors.New("fitted storage estimates overflow the shared reserve")
				}
				known += *size
			}
			delete(fittedBytes, role)
		}
		if group.ReserveBytes < known {
			return fmt.Errorf("reviewed shared reserve for %s is below its known storage estimates", strings.Join(group.Roles, ", "))
		}
	}
	for _, target := range plan.Targets {
		minimum := provisioning.RoleReserveBytes[target.Role]
		if size := fittedBytes[target.Role]; size != nil {
			minimum = max(minimum, *size)
		}
		if target.RequiredBytes < minimum {
			return fmt.Errorf("reviewed %s allocation does not cover its accepted physical reserve", target.Role)
		}
	}
	return nil
}

func loadCaptureComposeEffects(p *Profile, c captureTransition, out io.Writer) (*captureComposeEffects, error) {
	files, err := readPlacementDocument[captureReviewFiles](filepath.Join(p.Layout().captureAttempt(c), "review.json"))
	if err != nil {
		return nil, err
	}
	return newCaptureComposeEffects(p, c, files, out)
}

// RollbackCapture restores the reviewing installation's observing route.
// It can resume after report expiry using the exact retained capture review.
func RollbackCapture(ctx context.Context, p *Profile, confirm string, out io.Writer) error {
	if confirm != p.Installation {
		return errors.New("capture rollback requires explicit confirmation of the installation name")
	}
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return err
	}
	defer unlock()
	c, err := loadCaptureTransition(p.Layout(), p.Installation)
	if err != nil {
		return err
	}
	if c == nil {
		return errors.New("there is no capture transition to roll back")
	}
	f, err := loadCaptureComposeEffects(p, *c, out)
	if err != nil {
		return err
	}
	c.Phase = captureStageIntent
	return executeCaptureTransition(ctx, p.Layout(), *c, true, f)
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
	f, err := os.Open(path)
	if err != nil {
		return sizing.Report{}, errors.New("read the reviewed sizing report")
	}
	defer f.Close()
	return decodeActivationReport(f)
}

func decodeActivationReport(r io.Reader) (sizing.Report, error) {
	const limit = sizing.DocumentMaxBytes // customer Compose installs have one gateway scope
	var out sizing.Report
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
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

func (p *Profile) verifyActivationHost(ctx context.Context, report sizing.Report, placement CapturePlacement, approval *verifiedCaptureHostSupport) error {
	if err := p.verifyObservationProcesses(ctx); err != nil {
		return fmt.Errorf("verify the live observing installation before activation: %w", err)
	}
	probe := defaultCaptureProbe()
	probe.hostSupport = approval
	info, raw, err := readCaptureEngine(ctx, probe.docker)
	if err != nil {
		return err
	}
	tuple, digest, err := assessCaptureHost(ctx, raw, info, probe)
	if err != nil || tuple != placement.Binding.HostTuple || digest != placement.Binding.HostSupportSHA256 {
		return errors.Join(errors.New("activation requires the same verified host support as placement"), err)
	}
	if p.ReferenceProfile == "" || p.ReferenceProfile != report.Calibration.ReferenceProfile {
		return errors.New("activation requires the accepted fit for this reference profile")
	}
	return nil
}
