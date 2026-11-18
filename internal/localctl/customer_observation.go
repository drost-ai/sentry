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
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/platform/sizing"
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

// customerActivation reads only ownership and lifecycle metadata. An applied
// legacy installation keeps its capture posture. A valid old checkpoint also
// preserves a preparation interrupted before it could write ownership.
func (p *Profile) customerActivation(now time.Time) (string, int64, error) {
	var mode string
	var start int64
	bind := func(candidate string, candidateStart int64) error {
		switch candidate {
		case "":
			candidate = ActivationActive // persisted pre-observation state
		case ActivationObserving:
			if candidateStart < 0 || candidateStart%86400 != 0 {
				return errors.New("persisted observation window is invalid")
			}
		case ActivationActive:
		default:
			return errors.New("persisted activation is invalid")
		}
		if mode != "" && (mode != candidate || start != candidateStart) {
			return errors.New("ownership and checkpoints disagree on activation or observation window")
		}
		mode, start = candidate, candidateStart
		return nil
	}
	if owned, err := LoadOwned(p); err == nil {
		if owned.Format != OwnedFormat || owned.Installation != p.Installation || owned.Mode != p.Mode || owned.PlanDigest == "" {
			return "", 0, errors.New("ownership does not identify a previously applied installation")
		}
		if err := bind(owned.Activation, owned.ObservationStart); err != nil {
			return "", 0, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", 0, fmt.Errorf("read installation ownership: %w", err)
	}
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return "", 0, err
	}
	if cp.Installation != p.Installation {
		return "", 0, errors.New("checkpoints belong to another installation")
	}
	if cp.PlanDigest != "" || cp.Activation != "" {
		if err := bind(cp.Activation, cp.ObservationStart); err != nil {
			return "", 0, err
		}
	}
	if mode == "" {
		mode, start = ActivationObserving, now.UTC().Truncate(24*time.Hour).Unix()
	}
	if declared := p.Customer.Activation; declared != "" && declared != mode {
		return "", 0, errors.New("profile activation disagrees with installation state; use the reviewed activation operation")
	}
	return mode, start, nil
}

func (p *Profile) checkActivationBinding() error {
	mode, start, err := p.customerActivation(time.Now())
	if err != nil {
		return err
	}
	if mode != p.activation || start != p.observationStart {
		return errors.New("installation activation or observation window changed; reload and review the plan")
	}
	return nil
}

func (l Layout) observationMinutes() string { return filepath.Join(l.Root, "observation-minutes") }
func (l Layout) sizingState() string        { return filepath.Join(l.Root, "sizing-state") }
func (l Layout) observationPlan() string    { return filepath.Join(l.Config, "observation-plan.json") }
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
	var cfg gateway.Config
	dec := json.NewDecoder(bytes.NewReader(renderJSON(p.GatewayConfig())))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return sizing.Plan{}, fmt.Errorf("decode rendered observing gateway: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return sizing.Plan{}, fmt.Errorf("validate rendered observing gateway: %w", err)
	}
	digest, err := gateway.ObservationConfigDigest(&cfg)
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
	if p.observing() && !p.releaseReads(platform.ConfigFeatureObservationSizing) {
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
	if err := p.validateObservationPlacement(services); err != nil {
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
	Project, Service  string
	Running, ReadOnly bool
	Command           []string
	NetworkMode       string
	Mounts            map[string]string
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
		Config struct {
			Cmd    []string
			Labels map[string]string
		}
		State      struct{ Running bool }
		Mounts     []struct{ Source, Destination string }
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
		mounts := map[string]string{}
		for _, mount := range row.Mounts {
			mounts[mount.Destination] = mount.Source
		}
		result = append(result, observationContainer{
			Project: labels["com.docker.compose.project"], Service: labels["com.docker.compose.service"],
			Running: row.State.Running, ReadOnly: row.HostConfig.ReadonlyRootfs,
			Command: row.Config.Cmd, NetworkMode: row.HostConfig.NetworkMode, Mounts: mounts,
		})
	}
	return result, nil
}

func (p *Profile) validateObservationPlacement(rows []observationContainer) error {
	l := p.Layout()
	for _, row := range rows {
		switch row.Service {
		case "gateway":
			if row.Project == p.composeProject() && row.Mounts[observationDirInContainer] == l.observationMinutes() &&
				row.Mounts["/state/config/gateway.json"] == filepath.Join(l.Config, "gateway.json") {
				continue
			}
		case "sizing-collector":
			if row.Project == p.composeProject() && row.Mounts[sizingStateInContainer] == l.sizingState() &&
				row.Mounts[collectionPlanInContainer] == l.observationPlan() {
				continue
			}
		case "frontdoor":
			if row.Project == p.edgeComposeProject() && row.Mounts["/edge/state"] == l.observationEdgeState() &&
				row.Mounts["/edge/config"] == l.edgeConfig() {
				continue
			}
		case "restoration":
			if row.Project == p.edgeComposeProject() && row.Mounts["/edge/config"] == l.edgeConfig() {
				continue
			}
		}
		return errors.New("existing container placement disagrees with the observing installation; restore the original installation state")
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
	return p.validateObservationPlacement(rows)
}

func (p *Profile) verifyObservationProcesses(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	rows, err := p.observationContainers(ctx)
	if err != nil {
		return err
	}
	if err := p.validateObservationPlacement(rows); err != nil {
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
