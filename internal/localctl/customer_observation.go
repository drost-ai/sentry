package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gatewayconfig"
	sizing "github.com/drost-ai/sentry/internal/platform/sizing/contract"
)

const (
	ActivationObserving       = "observing"
	ActivationActive          = "active"
	observationDays           = 14
	observationDirInContainer = "/state/observation-minutes"
	sizingStateInContainer    = "/state/sizing-state"
	collectionPlanInContainer = "/state/config/observation-plan.json"
)

func (p *Profile) observing() bool { return p.customer() && p.activation == ActivationObserving }

type observationState struct {
	mode  string
	start int64
	store string
}

func persistedObservation(mode string, start int64, store string) (observationState, error) {
	switch mode {
	case "", ActivationActive:
		if start != 0 || store != "" {
			return observationState{}, errors.New("active installation has an observation window")
		}
		return observationState{mode: ActivationActive}, nil
	case ActivationObserving:
		if start < 0 || start%86400 != 0 || (store != "" && store != strconv.FormatInt(start, 10)) {
			return observationState{}, errors.New("persisted observation window is invalid")
		}
		return observationState{mode, start, store}, nil
	default:
		return observationState{}, errors.New("persisted activation is invalid")
	}
}

// customerActivation reads only ownership and lifecycle metadata. An applied
// legacy installation keeps its capture posture. A valid old checkpoint also
// preserves a preparation interrupted before it could write ownership.
func (p *Profile) customerActivation(now time.Time) (observationState, string, error) {
	var applied, checkpoint, pending observationState
	if owned, err := LoadOwned(p); err == nil {
		if owned.Format != OwnedFormat || owned.Installation != p.Installation || owned.Mode != p.Mode || owned.PlanDigest == "" {
			return observationState{}, "", errors.New("ownership does not identify a previously applied installation")
		}
		if applied, err = persistedObservation(owned.Activation, owned.ObservationStart, owned.ObservationStore); err != nil {
			return observationState{}, "", err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return observationState{}, "", fmt.Errorf("read installation ownership: %w", err)
	}
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return observationState{}, "", err
	}
	if cp.Installation != p.Installation {
		return observationState{}, "", errors.New("checkpoints belong to another installation")
	}
	if cp.PlanDigest != "" || cp.Activation != "" {
		if checkpoint, err = persistedObservation(cp.Activation, cp.ObservationStart, cp.ObservationStore); err != nil {
			return observationState{}, "", err
		}
	}
	if cp.NextObservationStart != 0 {
		pending, err = persistedObservation(ActivationObserving, cp.NextObservationStart, strconv.FormatInt(cp.NextObservationStart, 10))
		if err != nil || checkpoint.mode != ActivationObserving || pending.start <= checkpoint.start {
			return observationState{}, "", errors.New("invalid pending observation renewal")
		}
	}
	transition, err := loadCaptureTransition(p.Layout(), p.Installation)
	if err != nil {
		return observationState{}, "", err
	}
	if transition != nil && transition.ProfileSHA256 == p.Digest() {
		switch transition.Phase {
		case captureConfirmed:
			published, err := capturePosturePublished(p)
			if err != nil {
				return observationState{}, "", err
			}
			if published {
				return observationState{mode: ActivationActive}, "", nil
			}
			return observationState{mode: ActivationObserving, start: transition.ObservationStart, store: transition.ObservationStore}, "", nil
		case captureRollback:
			return observationState{mode: ActivationObserving, start: transition.ObservationStart, store: transition.ObservationStore}, "", nil
		}
	}
	if applied.mode != "" && checkpoint.mode != "" && applied != checkpoint && applied != pending {
		return observationState{}, "", errors.New("ownership and checkpoints disagree on activation or observation window")
	}
	current := applied
	if current.mode == "" {
		current = checkpoint
	}
	today := now.UTC().Truncate(24 * time.Hour).Unix()
	if current.mode == "" {
		current = observationState{mode: ActivationObserving, start: today}
	}
	if declared := p.Customer.Activation; declared != "" && declared != current.mode {
		return observationState{}, "", errors.New("profile activation disagrees with installation state; use the reviewed activation operation")
	}
	requested := p.Customer.ObservationStart
	if requested == "" {
		if pending.mode != "" {
			return observationState{}, "", errors.New("resume the pending observation renewal with its reviewed profile")
		}
		return current, "", nil
	}
	date, err := time.Parse(time.DateOnly, requested)
	if err != nil || current.mode != ActivationObserving || date.Unix() < current.start || date.Unix() > 253400000000 ||
		(pending.mode != "" && date.Unix() != pending.start) {
		return observationState{}, "", errors.New("observation_start must select a current or later supported UTC day and agree with any pending renewal")
	}
	if pending.mode != "" {
		return pending, p.Layout().sizingWindow(checkpoint.store), nil
	}
	if date.Unix() == current.start {
		return current, "", nil
	}
	return observationState{ActivationObserving, date.Unix(), strconv.FormatInt(date.Unix(), 10)}, p.Layout().sizingWindow(current.store), nil
}

func (p *Profile) checkActivationBinding() error {
	state, _, err := p.customerActivation(time.Now())
	if err != nil {
		return err
	}
	if state != (observationState{p.activation, p.observationStart, p.observationStore}) {
		return errors.New("installation activation or observation window changed; reload and review the plan")
	}
	return nil
}

func (l Layout) observationMinutes() string { return filepath.Join(l.Root, "observation-minutes") }
func (l Layout) sizingState() string        { return filepath.Join(l.Root, "sizing-state") }
func (l Layout) sizingWindow(key string) string {
	if key == "" {
		return l.sizingState()
	}
	return filepath.Join(l.Root, "sizing-windows", key)
}

func (p *Profile) sizingStore() string { return p.Layout().sizingWindow(p.observationStore) }

func (l Layout) observationPlan() string { return filepath.Join(l.Config, "observation-plan.json") }
func (l Layout) observationEdgeState() string {
	return filepath.Join(l.edgeRoot(), "observing-frontdoor-state")
}
func (p *Profile) customerFrontDoorState() string {
	if p.observing() {
		return p.Layout().observationEdgeState()
	}
	return p.Layout().edgeState()
}

func (p *Profile) observationCollectionPlan() (sizing.Plan, error) {
	var cfg gatewayconfig.Config
	dec := json.NewDecoder(bytes.NewReader(renderJSON(p.GatewayConfig())))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return sizing.Plan{}, fmt.Errorf("decode rendered observing gateway: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return sizing.Plan{}, fmt.Errorf("validate rendered observing gateway: %w", err)
	}
	digest, err := gatewayconfig.ObservationConfigDigest(&cfg)
	if err != nil {
		return sizing.Plan{}, err
	}
	return sizing.Plan{Format: sizing.PlanFormat, Installation: p.Installation, StartUnix: p.observationStart,
		Days: observationDays, Sources: []sizing.Input{{
			ID: "gateway", Directory: observationDirInContainer, ConfigSHA256: digest,
			Gateway: &sizing.GatewayScope{Target: cfg.Target, Route: cfg.Observation.RouteID},
		}}}, nil
}

func (p *Profile) verifyObservingRelease() error {
	if p.observing() && !p.releaseReads(contract.PlatformFeatureObservationSizing) {
		return errors.New("the selected release does not support installed observation sizing")
	}
	return nil
}

func (p *Profile) startObservingRuntime(cp *Checkpoints, began time.Time, out io.Writer) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	services, err := p.observationContainers(ctx)
	if err != nil {
		return "", err
	}
	if err := p.validateObservationPlacement(services, true); err != nil {
		return "", err
	}
	file := composeFile(p)
	// There are no capture services in the observing manifest. Avoid
	// removal of orphans even if unrelated state is found later.
	if err := composeProjectRun(p.composeProject(), file, out, "up", "-d", "gateway", "sizing-collector"); err != nil {
		return "", err
	}
	for _, name := range []string{"gateway", "sizing-collector"} {
		if _, err := p.restartIfChanged(cp, p.composeProject(), file, name, began, out); err != nil {
			return "", err
		}
	}
	return "gateway observation and five-minute collector started", nil
}

type observationContainer struct {
	ID                string
	Project, Service  string
	Running, ReadOnly bool
	Command           []string
	NetworkMode       string
	Mounts            map[string]observationMount
}

type observationMount struct {
	Source, Destination, Type string
	RW                        bool
}

func (p *Profile) observationContainers(ctx context.Context) ([]observationContainer, error) {
	idsRaw, err := localStorageDocker(ctx, "ps", "-aq", "--filter", "label=ai.drost.sentry.installation="+p.Installation)
	if err != nil {
		return nil, errors.New("read observing services from the local Docker daemon")
	}
	ids := strings.Fields(string(idsRaw))
	if len(ids) == 0 {
		return nil, nil
	}
	if len(ids) > 16 {
		return nil, errors.New("unexpected number of containers for the observing installation")
	}
	raw, err := localStorageDocker(ctx, append([]string{"inspect", "--type", "container"}, ids...)...)
	if err != nil {
		return nil, errors.New("inspect observing services on the local Docker daemon")
	}
	var rows []struct {
		ID     string
		Config struct {
			Cmd    []string
			Labels map[string]string
		}
		State      struct{ Running bool }
		Mounts     []observationMount
		HostConfig struct {
			ReadonlyRootfs bool
			NetworkMode    string
		}
	}
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) != len(ids) {
		return nil, errors.New("invalid observing service inventory")
	}
	result := make([]observationContainer, 0, len(rows))
	for _, row := range rows {
		labels := row.Config.Labels
		mounts := map[string]observationMount{}
		for _, mount := range row.Mounts {
			if _, repeated := mounts[mount.Destination]; repeated {
				return nil, errors.New("observing container has repeated mount destinations")
			}
			mounts[mount.Destination] = mount
		}
		result = append(result, observationContainer{
			ID: row.ID, Project: labels["com.docker.compose.project"], Service: labels["com.docker.compose.service"],
			Running: row.State.Running, ReadOnly: row.HostConfig.ReadonlyRootfs,
			Command: row.Config.Cmd, NetworkMode: row.HostConfig.NetworkMode, Mounts: mounts,
		})
	}
	return result, nil
}

func (p *Profile) validateObservationPlacement(rows []observationContainer, renewing bool) error {
	l := p.Layout()
	for _, row := range rows {
		bind := func(dest, source string, writable bool) bool {
			mount, found := row.Mounts[dest]
			return found && mount.Type == "bind" && mount.Source == source && mount.RW == writable
		}
		switch row.Service {
		case "gateway":
			if row.Project == p.composeProject() && len(row.Mounts) == 3 &&
				bind(observationDirInContainer, l.observationMinutes(), true) &&
				bind("/state/config/gateway.json", filepath.Join(l.Config, "gateway.json"), false) &&
				bind("/state/edge-tls", l.tlsLive(), false) {
				continue
			}
		case "sizing-collector":
			currentStore := bind(sizingStateInContainer, p.sizingStore(), true)
			previousStore := renewing && p.previousObservationStore != "" &&
				bind(sizingStateInContainer, p.previousObservationStore, true)
			if row.Project == p.composeProject() && len(row.Mounts) == 3 && (currentStore || previousStore) &&
				bind(collectionPlanInContainer, l.observationPlan(), false) &&
				bind(observationDirInContainer, l.observationMinutes(), false) {
				continue
			}
		case "frontdoor":
			if row.Project == p.edgeComposeProject() && len(row.Mounts) == 3 &&
				bind("/edge/state", l.observationEdgeState(), true) &&
				bind("/edge/config", l.edgeConfig(), false) && bind("/edge/keys/frontdoor.key", l.frontDoorKey(), false) {
				continue
			}
		case "restoration":
			if row.Project == p.edgeComposeProject() && len(row.Mounts) == 2 &&
				bind("/edge/config/restoration.json", filepath.Join(l.edgeConfig(), "restoration.json"), false) &&
				bind("/edge/tls", l.tlsLive(), false) {
				continue
			}
		}
		return fmt.Errorf("container %s mounts or placement disagree with the observing installation", row.Service)
	}
	return nil
}

func (p *Profile) preflightObservationPlacement() error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rows, err := p.observationContainers(ctx)
	if err != nil {
		return err
	}
	return p.validateObservationPlacement(rows, true)
}

func (p *Profile) verifyObservationProcesses(ctx context.Context) error {
	return p.verifyObservationProcessesExcept(ctx, "")
}

func (p *Profile) verifyObservationProcessesExcept(ctx context.Context, stagedPostgresID string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	rows, err := p.observationContainers(ctx)
	if err != nil {
		return err
	}
	if stagedPostgresID != "" {
		before := len(rows)
		rows = slices.DeleteFunc(rows, func(row observationContainer) bool { return row.ID == stagedPostgresID })
		if len(rows) != before-1 {
			return errors.New("verified staged postgres changed during observation inventory")
		}
	}
	if err := p.validateObservationPlacement(rows, false); err != nil {
		return err
	}
	expected := map[string]string{"gateway": p.composeProject(), "sizing-collector": p.composeProject(),
		"frontdoor": p.edgeComposeProject(), "restoration": p.edgeComposeProject()}
	for _, row := range rows {
		if row.Project != expected[row.Service] || row.Project == "" || !row.Running || !row.ReadOnly {
			return errors.New("unexpected or inactive container in the observing installation")
		}
		if row.Service == "sizing-collector" && (row.NetworkMode != "none" ||
			!slices.Equal(row.Command, []string{"/sentry/sentry-platform", "sizing-collect", "-plan", collectionPlanInContainer,
				"-state-dir", sizingStateInContainer, "-interval", "5m"})) {
			return errors.New("observing collector command or network isolation differs from the plan")
		}
		delete(expected, row.Service)
	}
	if len(expected) != 0 {
		return errors.New("a planned observing service is missing")
	}
	return nil
}
