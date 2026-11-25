package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

type captureReviewFiles struct {
	HostSupport *signedCaptureHostSupport `json:"host_support,omitempty"`
	Plan        CapturePlan               `json:"plan"`
	Placement   CapturePlacement          `json:"placement"`
}

type captureComposeEffects struct {
	observer, active *Profile
	review           captureReviewFiles
	runtime, edge    composeManifest
	observerFiles    map[string][]byte
	activeFiles      map[string][]byte
	cutover          bool
	out              io.Writer
	probe            captureProbe
}

func (l Layout) captureAttempt(c captureTransition) string {
	return filepath.Join(l.Root, "capture-attempt-"+c.reviewID())
}

func newCaptureComposeEffects(p *Profile, c captureTransition, review captureReviewFiles, out io.Writer) (*captureComposeEffects, error) {
	if c.ProfileSHA256 != p.Digest() || review.Plan.ProfileSHA256 != c.ProfileSHA256 ||
		review.Plan.Digest != review.Plan.digest() || c.Binding.PlanSHA256 != review.Plan.Digest ||
		c.Binding.ObservingPlanSHA256 != review.Plan.ObservingPlanSHA256 ||
		review.Placement.Format != CapturePlacementFormat || review.Placement.BindingSHA256 != c.BindingSHA256 ||
		sha256Hex(renderJSON(review.Placement.Binding)) != c.BindingSHA256 {
		return nil, errors.New("capture requires the exact reviewed profile, target and placement")
	}
	r, err := p.release()
	if err != nil || r.Verified.Digest != c.Binding.ReleaseSHA256 || review.Plan.ReleaseManifestSHA256 != c.Binding.ReleaseSHA256 {
		return nil, errors.New("capture transition requires its exact verified release")
	}
	if pg := p.postgres(); pg == nil || review.Plan.BackupSourceScan != pg.BackupSourceScan {
		return nil, errors.New("rendered backup source scan differs from the reviewed capture plan")
	}
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return nil, err
	}
	old, active := *p, *p
	old.activation, old.observationStart, old.observationStore = ActivationObserving, c.ObservationStart, c.ObservationStore
	active.activation, active.observationStart, active.observationStore = ActivationActive, 0, ""
	active.previousObservationStore = ""
	f := &captureComposeEffects{observer: &old, active: &active, review: review, cutover: cp.CutoverDone,
		out: out, probe: defaultCaptureProbe()}
	if review.HostSupport != nil {
		authority, err := verifyCaptureHostSupport(p, *review.HostSupport)
		if err != nil || authority.Digest != c.Binding.HostSupportSHA256 || authority.HostID != c.Binding.HostTuple {
			return nil, errors.Join(errors.New("reviewed host-support binding changed"), err)
		}
		// Freshness is checked during live placement. Rollback retains its
		// recovery path after the support decision expires.
		f.probe.hostSupport = authority
	} else if c.Binding.HostSupportSHA256 != "" {
		return nil, errors.New("capture requires the retained signed host-support decision")
	}
	f.observerFiles = captureRouteFiles(&old)
	f.activeFiles = captureRouteFiles(&active)
	l := p.Layout()
	runtime, edge := f.activeFiles[composeFile(&active)], f.activeFiles[edgeComposeFile(l, f.cutover)]
	if sha256Hex(runtime) != review.Plan.RuntimeSHA256 || sha256Hex(edge) != review.Plan.EdgeSHA256 ||
		json.Unmarshal(runtime, &f.runtime) != nil || json.Unmarshal(edge, &f.edge) != nil {
		return nil, errors.New("rendered capture Compose files differ from the reviewed target")
	}
	for role, path := range f.configPaths() {
		if sha256Hex(f.activeFiles[path]) != review.Plan.ConfigSHA256[role] {
			return nil, fmt.Errorf("rendered %s config differs from capture review", role)
		}
	}
	return f, nil
}

func captureRouteFiles(p *Profile) map[string][]byte {
	l := p.Layout()
	files := p.files()
	selected := map[string][]byte{}
	for _, path := range []string{
		composeFile(p), filepath.Join(l.Config, "gateway.json"), filepath.Join(l.Config, "platform.json"),
		filepath.Join(l.edgeConfig(), "frontdoor.json"), filepath.Join(l.edgeConfig(), "restoration.json"),
		edgeComposeFile(l, false), edgeComposeFile(l, true), l.observationPlan(),
	} {
		if content := files[path]; content != nil {
			selected[path] = content
		}
	}
	return selected
}

func (f *captureComposeEffects) configPaths() map[string]string {
	l := f.active.Layout()
	return map[string]string{
		"gateway": filepath.Join(l.Config, "gateway.json"), "platform": filepath.Join(l.Config, "platform.json"),
		"frontdoor": filepath.Join(l.edgeConfig(), "frontdoor.json"), "restoration": filepath.Join(l.edgeConfig(), "restoration.json"),
	}
}

func captureWriteFiles(files map[string][]byte) error {
	for path, want := range files {
		if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, want) {
			continue
		}
		if err := writeFile(path, want, 0600, true); err != nil {
			return err
		}
	}
	return nil
}

func captureFilesMatch(files map[string][]byte) bool {
	for path, expected := range files {
		if actual, err := os.ReadFile(path); err != nil || !bytes.Equal(actual, expected) {
			return false
		}
	}
	return true
}

func captureAttemptDir(l Layout, c captureTransition) (string, error) {
	dir := l.captureAttempt(c)
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("capture attempt directory is not private")
	}
	return dir, syncDir(l.Root)
}

func (f *captureComposeEffects) inventory(ctx context.Context, c captureTransition) (map[string]captureVolumeUser, error) {
	info, _, err := readCaptureEngine(ctx, f.probe.docker)
	actual, cliErr := exec.CommandContext(ctx, "docker", "info", "--format", "{{.ID}}").Output()
	if err != nil || cliErr != nil || strings.TrimSpace(string(actual)) != info.ID ||
		info.ID != c.Binding.DockerDaemon || info.DockerRootDir != c.Binding.DockerRoot ||
		info.Driver != c.Binding.StorageDriver || info.imageStore != c.Binding.ImageStore {
		return nil, errors.New("capture transition detected a different Docker daemon")
	}
	rows := map[string]captureVolumeUser{}
	for _, project := range []string{f.active.composeProject(), f.active.edgeComposeProject()} {
		data, err := f.probe.docker(ctx, "ps", "-aq", "--no-trunc", "--filter", "label=com.docker.compose.project="+project)
		if err != nil {
			return nil, err
		}
		ids := strings.Fields(string(data))
		if len(ids) == 0 {
			continue
		}
		if len(ids) > 8 {
			return nil, errors.New("capture transition found an unexpected project population")
		}
		for _, id := range ids {
			if !captureDigest(id) {
				return nil, errors.New("invalid capture container identity")
			}
		}
		raw, err := f.probe.docker(ctx, append([]string{"inspect", "--type", "container"}, ids...)...)
		var inspected []captureVolumeUser
		if err != nil || json.Unmarshal(raw, &inspected) != nil || len(inspected) != len(ids) {
			return nil, errors.New("cannot inspect the capture project's live containers")
		}
		for _, row := range inspected {
			labels := row.Config.Labels
			role := labels["ai.drost.sentry.component"]
			wantProject := f.active.composeProject()
			if role == "frontdoor" || role == "restoration" {
				wantProject = f.active.edgeComposeProject()
			}
			if _, exists := rows[role]; exists || !slices.Contains(ids, row.ID) ||
				!slices.Contains([]string{"gateway", "sizing-collector", "platform", "postgres", "frontdoor", "restoration"}, role) ||
				wantProject != project || labels["com.docker.compose.project"] != project ||
				labels["com.docker.compose.service"] != role || labels["ai.drost.sentry.installation"] != c.Installation {
				return nil, errors.New("cannot operate on a foreign or duplicate capture container")
			}
			rows[role] = row
		}
	}
	return rows, nil
}

func (f *captureComposeEffects) verifyRuntime(c captureTransition, role string, row captureVolumeUser, spec composeService) error {
	imageIndex := 0
	if role == "frontdoor" || role == "restoration" {
		imageIndex = 1
	}
	if len(c.Binding.Images) != 3 || row.Image != c.Binding.Images[imageIndex] || !row.State.Running ||
		row.State.Paused || row.State.Restarting || row.Config.User != spec.User ||
		!slices.Equal(row.Config.Cmd, spec.Command) || row.HostConfig.CgroupParent != f.review.Plan.Slice ||
		row.HostConfig.Privileged || !row.HostConfig.ReadonlyRootfs || row.HostConfig.UsernsMode != "" ||
		(row.HostConfig.PidMode != "" && row.HostConfig.PidMode != "private") ||
		len(row.HostConfig.CapAdd) != 0 || len(row.HostConfig.GroupAdd) != 0 ||
		f.probe.processInSlice(row.State.Pid, c.Binding.Slice.Path) != nil || len(row.Mounts) != len(spec.Volumes) {
		return fmt.Errorf("%s container differs from the reviewed capture runtime", role)
	}
	expected := map[string]string{}
	for _, volume := range spec.Volumes {
		_, dest, ok := strings.Cut(volume, ":")
		if !ok {
			return errors.New("invalid reviewed capture mount")
		}
		path, _, _ := strings.Cut(dest, ":")
		expected[path] = volume
	}
	for _, mount := range row.Mounts {
		source, rest, ok := strings.Cut(expected[mount.Destination], ":")
		dest, mode, _ := strings.Cut(rest, ":")
		source = strings.ReplaceAll(source, "$$", "$")
		matches := filepath.IsAbs(source) && mount.Type == "bind" && mount.Source == source ||
			!filepath.IsAbs(source) && mount.Type == "volume" && mount.Name == f.active.composeProject()+"_"+source
		if !ok || !matches || dest != mount.Destination || mount.RW != (mode != "ro") {
			return fmt.Errorf("%s container mount %s differs from the reviewed capture runtime", role, mount.Destination)
		}
		delete(expected, mount.Destination)
	}
	return nil
}

func (f *captureComposeEffects) observerRoute(rows map[string]captureVolumeUser) bool {
	old := f.observer
	var observing []observationContainer
	for _, role := range []string{"gateway", "sizing-collector", "frontdoor", "restoration"} {
		row, found := rows[role]
		if !found || !row.State.Running || row.State.Paused || row.State.Restarting {
			return false
		}
		mounts := map[string]observationMount{}
		for _, m := range row.Mounts {
			mounts[m.Destination] = observationMount{Source: m.Source, Destination: m.Destination, Type: m.Type, RW: m.RW}
		}
		observing = append(observing, observationContainer{
			ID: row.ID, Project: row.Config.Labels["com.docker.compose.project"], Service: role, Running: true,
			ReadOnly: row.HostConfig.ReadonlyRootfs, Command: row.Config.Cmd, NetworkMode: row.HostConfig.NetworkMode, Mounts: mounts,
		})
		if !row.HostConfig.ReadonlyRootfs || role == "sizing-collector" && row.HostConfig.NetworkMode != "none" {
			return false
		}
	}
	return old.validateObservationPlacement(observing, false) == nil && captureFilesMatch(f.observerFiles)
}

func (f *captureComposeEffects) rollbackContinuity(c captureTransition) error {
	for _, target := range c.Binding.Targets {
		actual, _, err := f.probe.path(target.Path, false)
		if err != nil || actual.Device != target.Device || actual.MountID != target.MountID || actual.Inode != target.Inode {
			return fmt.Errorf("capture storage role %s changed identity", target.Role)
		}
	}
	return nil
}

func (f *captureComposeEffects) observe(ctx context.Context, c captureTransition) (captureObservedState, error) {
	rows, err := f.inventory(ctx, c)
	if err != nil {
		return captureObservedState{}, err
	}
	l := f.active.Layout()
	state := captureObservedState{PlacementSHA256: c.BindingSHA256, ObservingPlanSHA256: c.Binding.ObservingPlanSHA256,
		ObservingRoute: f.observerRoute(rows)}
	pg, platform := rows["postgres"], rows["platform"]
	stageID, stageErr := os.ReadFile(filepath.Join(l.captureAttempt(c), "staged-postgres"))
	if stageErr != nil && !errors.Is(stageErr, os.ErrNotExist) {
		return state, stageErr
	}
	if string(stageID) == pg.ID && pg.State.Running && pg.ID == c.StagedPostgresID && f.verifyRuntime(c, "platform", platform, f.runtime.Services["platform"]) == nil {
		state.StagedReady, state.StagedPostgresID = true, pg.ID
		admin, err := f.active.adminClient()
		if err != nil {
			return state, err
		}
		var grants contract.GrantList
		if err := admin.Do(ctx, http.MethodGet, "/v1/admin/grants", nil, &grants); err != nil {
			return state, err
		}
		state.AgentAuthority = slices.ContainsFunc(grants.Grants, func(g contract.Grant) bool {
			return g.Status == "active" && g.EffectiveAt(time.Now()) == nil && !captureVerificationGrant(g, c, f.active.Target.ID)
		})
	}
	if state.StagedReady && c.Phase != captureRollback && c.Phase != captureRolledBack {
		if err := f.verifyFittedBackupSource(ctx, pg.ID); err != nil {
			state.PlacementSHA256 = ""
		}
	}
	state.CaptureRoute = f.verifyRuntime(c, "gateway", rows["gateway"], f.runtime.Services["gateway"]) == nil &&
		f.verifyRuntime(c, "frontdoor", rows["frontdoor"], f.edge.Services["frontdoor"]) == nil &&
		f.verifyRuntime(c, "restoration", rows["restoration"], f.edge.Services["restoration"]) == nil &&
		captureFilesMatch(f.activeFiles)
	if state.CaptureRoute && state.StagedReady {
		receipt, err := readPlacementDocument[contract.TransactionView](filepath.Join(l.captureAttempt(c), "receipt.json"))
		if err == nil {
			_, retentionErr := f.captureRetention(ctx, c, false)
			state.CaptureReceiptVerified = retentionErr == nil &&
				f.checkReceipt(ctx, c, receipt.RequestID, receipt.FinalEvidenceID) == nil
			if state.CaptureReceiptVerified && c.Phase == captureConfirmed {
				if err := f.recheck(ctx, c, rows); err != nil {
					state.PlacementSHA256 = ""
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return state, err
		}
	}
	if c.Phase == captureRollback || c.Phase == captureRolledBack {
		proof, err := readPlacementDocument[[]captureMeasuredTarget](filepath.Join(l.captureAttempt(c), "rollback.json"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return state, err
		}
		state.CaptureEvidenceRetained = err == nil && bytes.Equal(renderJSON(proof), renderJSON(c.Binding.Targets)) &&
			state.ObservingRoute && pg.ID == "" && platform.ID == "" && f.rollbackContinuity(c) == nil
	}
	return state, nil
}

func (f *captureComposeEffects) recheck(ctx context.Context, c captureTransition, rows map[string]captureVolumeUser) error {
	probe := f.probe
	if row := rows["postgres"]; row.State.Running {
		probe.stagedPostgresID = c.StagedPostgresID
	}
	if row := rows["platform"]; row.State.Running {
		if err := f.verifyRuntime(c, "platform", row, f.runtime.Services["platform"]); err != nil {
			return err
		}
		probe.stagedPlatformID = row.ID
	}
	_, err := checkCapturePlacement(ctx, f.active.composeProject(), f.review.Plan, &f.review.Placement, probe)
	return err
}

func (f *captureComposeEffects) verifyPostgresBeforeStart(ctx context.Context, c captureTransition, pg captureVolumeUser) error {
	if len(c.Binding.Images) != 3 || !captureDigest(pg.ID) ||
		c.StagedPostgresID != "" && pg.ID != c.StagedPostgresID {
		return errors.New("staging did not produce the reviewed PostgreSQL container")
	}
	data, err := f.probe.docker(ctx, "image", "inspect", "--format", "{{json .Config}}", c.Binding.Images[2])
	var config struct {
		User            string
		Env, Entrypoint []string
	}
	if err != nil || json.Unmarshal(data, &config) != nil || len(config.Entrypoint) == 0 {
		return errors.New("cannot inspect the pinned PostgreSQL startup image")
	}
	image := capturePostgresImage{id: c.Binding.Images[2], user: config.User, environment: config.Env, entrypoint: config.Entrypoint}
	volumes := map[string]captureVolume{}
	for _, target := range c.Binding.Targets {
		if target.Volume == "" {
			continue
		}
		v, err := readCaptureVolume(ctx, f.probe.docker, f.active.composeProject(), target.Volume)
		if err != nil || v.Mountpoint != target.Path {
			return errors.New("the staged PostgreSQL volume moved since review")
		}
		volumes[v.Name] = v
	}
	if !matchesCapturePostgresSpec(f.active.composeProject(), f.review.Plan, image, volumes, pg) {
		return errors.New("staged PostgreSQL startup, storage or effective limits differ")
	}
	return f.rollbackContinuity(c)
}

// capturePostgresCreateArgs returns the docker compose subcommand used to
// stage the pinned PostgreSQL container before verifyPostgresBeforeStart.
// docker compose create does not accept --no-deps; postgres declares no
// depends_on in the rendered capture manifest.
func capturePostgresCreateArgs() []string {
	return []string{"create", "--no-recreate", "postgres"}
}

func (f *captureComposeEffects) stage(ctx context.Context, c captureTransition) error {
	rows, err := f.inventory(ctx, c)
	if err != nil || !f.observerRoute(rows) {
		return errors.Join(errors.New("staging requires the reviewed observing route"), err)
	}
	if err := f.recheck(ctx, c, rows); err != nil {
		return err
	}
	l, p := f.active.Layout(), *f.active
	dir, err := captureAttemptDir(l, c)
	if err != nil {
		return err
	}
	if _, err := f.observer.customerReady(f.listen(), 30*time.Second); err != nil {
		return err
	}
	for _, path := range append(append(l.dirs(), p.extraDirs()...), f.active.customerDirList()...) {
		if err := os.MkdirAll(path, 0700); err != nil {
			return err
		}
	}
	created := func(kind, path string) { fmt.Fprintf(f.out, "  created %s %s\n", kind, path) }
	if err := p.prepareActiveKeys(created); err != nil {
		return err
	}
	if err := p.prepareAdminCredential(created); err != nil {
		return err
	}
	if _, err := p.ensureNetworks(); err != nil {
		return err
	}
	p.captureCompose = filepath.Join(dir, "compose.capture.json")
	platformConfig := f.configPaths()["platform"]
	if err := captureWriteFiles(map[string][]byte{
		p.captureCompose: f.activeFiles[composeFile(f.active)], platformConfig: f.activeFiles[platformConfig],
	}); err != nil {
		return err
	}
	if err := composeProjectRun(p.composeProject(), p.captureCompose, f.out, capturePostgresCreateArgs()...); err != nil {
		return err
	}
	rows, err = f.inventory(ctx, c)
	if err != nil {
		return err
	}
	pg := rows["postgres"]
	if err := f.verifyPostgresBeforeStart(ctx, c, pg); err != nil {
		return err
	}
	c.StagedPostgresID = pg.ID
	if err := saveCaptureTransition(l, c); err != nil {
		return err
	}
	if err := composeProjectRun(p.composeProject(), p.captureCompose, f.out, "start", "postgres"); err != nil {
		return err
	}
	if err := waitCaptureCheck(ctx, 2*time.Minute, func() error {
		_, err := f.probe.docker(ctx, "exec", pg.ID, "sh", "-ec", composePostgresReady)
		return err
	}); err != nil {
		return err
	}
	rows, err = f.inventory(ctx, c)
	if err != nil {
		return err
	}
	if err := f.recheck(ctx, c, rows); err != nil {
		return err
	}
	pinned, err := composePostgresPrepare(&p, f.out)
	if err != nil {
		return err
	}
	if err := f.verifyFittedBackupSource(ctx, pg.ID); err != nil {
		return err
	}
	if err := p.allowComposePlatformStart(pinned); err != nil {
		return err
	}
	if err := composeProjectRun(p.composeProject(), pinned, f.out, "up", "-d", "--no-deps", "platform"); err != nil {
		return err
	}
	if err := reconcileProfileClients(&p, f.out, false); err != nil {
		return err
	}
	if err := p.finishComposeUpgrade(); err != nil {
		return err
	}
	policy, err := f.captureRetention(ctx, c, true)
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, "retention-policy.json"), renderJSON(policy), 0600, true); err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, "staged-postgres"), []byte(pg.ID), 0600, true)
}

func (f *captureComposeEffects) switchRoute(ctx context.Context, c captureTransition) error {
	rows, err := f.inventory(ctx, c)
	if err != nil || !f.observerRoute(rows) {
		return errors.Join(errors.New("switch requires the reviewed observing route"), err)
	}
	if err := f.recheck(ctx, c, rows); err != nil {
		return err
	}
	if err := f.verifyFittedBackupSource(ctx, rows["postgres"].ID); err != nil {
		return err
	}
	if _, err := f.captureRetention(ctx, c, false); err != nil {
		return err
	}
	if err := captureWriteFiles(f.activeFiles); err != nil {
		return err
	}
	p, l := f.active, f.active.Layout()
	if err := composeProjectRun(p.composeProject(), composeFile(p), f.out, "up", "-d", "--no-deps", "--force-recreate", "gateway"); err != nil {
		return err
	}
	if err := composeProjectRun(p.edgeComposeProject(), edgeComposeFile(l, f.cutover), f.out, "up", "-d", "--force-recreate", "frontdoor", "restoration"); err != nil {
		return err
	}
	if err := f.stopRows(ctx, rows, "sizing-collector"); err != nil {
		return err
	}
	if _, err := p.customerReady(f.listen(), 60*time.Second); err != nil {
		return err
	}
	reqID, err := f.requestID(ctx)
	if err != nil {
		return err
	}
	receipt, err := f.awaitReceipt(ctx, c, reqID)
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(l.captureAttempt(c), "receipt.json"), renderJSON(receipt), 0600, false)
}

func (f *captureComposeEffects) listen() string {
	if f.cutover {
		return f.active.Customer.FrontDoor.Listen
	}
	return f.active.Customer.FrontDoor.StagingListen
}

func (f *captureComposeEffects) requestID(ctx context.Context) (string, error) {
	c, err := f.active.customerClient(f.listen(), 10*time.Second)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.active.appURL(f.active.adapterHealth()), nil)
	if err != nil {
		return "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	id := resp.Header.Get("Sentry-Request-Id")
	if err != nil || resp.TLS == nil || resp.StatusCode >= 500 || !contract.ValidID("rq", id) {
		return "", errors.New("capture probe did not return an identifiable TLS exchange")
	}
	return id, nil
}

func (f *captureComposeEffects) readReceipt(ctx context.Context, client *apiclient.Client, id string) (contract.TransactionView, error) {
	var receipt contract.TransactionView
	if !contract.ValidID("rq", id) {
		return receipt, errors.New("invalid capture probe request identity")
	}
	path := "/v1/transactions/" + id + "?target=" + url.QueryEscape(f.active.Target.ID)
	if err := client.Do(ctx, "GET", path, nil, &receipt); err != nil {
		return receipt, err
	}
	if receipt.RequestID != id || receipt.Target != f.active.Target.ID || receipt.State != "final" ||
		receipt.FinalizedAt == nil || !contract.ValidEvidenceID(receipt.FinalEvidenceID) {
		return receipt, errors.New("capture probe has no independently readable final evidence")
	}
	return receipt, nil
}

func (f *captureComposeEffects) awaitReceipt(ctx context.Context, c captureTransition, id string) (contract.TransactionView, error) {
	var witness contract.TransactionView
	err := f.withCaptureCredential(ctx, c, contract.RoleReader, func(client *apiclient.Client) error {
		return waitCaptureCheck(ctx, 20*time.Second, func() error {
			var err error
			witness, err = f.readReceipt(ctx, client, id)
			return err
		})
	})
	return witness, err
}

func (f *captureComposeEffects) checkReceipt(ctx context.Context, c captureTransition, request, evidence string) error {
	return f.withCaptureCredential(ctx, c, contract.RoleReader, func(client *apiclient.Client) error {
		receipt, err := f.readReceipt(ctx, client, request)
		if err != nil || receipt.FinalEvidenceID != evidence {
			return errors.Join(errors.New("capture probe evidence identity changed"), err)
		}
		return nil
	})
}

func waitCaptureCheck(ctx context.Context, timeout time.Duration, check func() error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		err := check()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-tick.C:
		}
	}
}

// Removing containers by their inspected IDs leaves every bind and named
// volume in place, including any partially committed capture state.
func (f *captureComposeEffects) stopRows(ctx context.Context, rows map[string]captureVolumeUser, roles ...string) error {
	for _, role := range roles {
		row, exists := rows[role]
		if !exists {
			continue
		}
		if row.State.Running {
			if _, err := f.probe.docker(ctx, "stop", "--time", "20", row.ID); err != nil {
				return err
			}
		}
		if role == "postgres" || role == "platform" {
			data, err := f.probe.docker(ctx, "inspect", "--type", "container", row.ID)
			var stopped []captureVolumeUser
			if err != nil || json.Unmarshal(data, &stopped) != nil || len(stopped) != 1 ||
				stopped[0].ID != row.ID || stopped[0].State.Running ||
				(stopped[0].State.Status != "created" && stopped[0].State.ExitCode != 0) {
				return fmt.Errorf("preserve the %s container for recovery after unverified writer shutdown", role)
			}
		}
		if _, err := f.probe.docker(ctx, "rm", row.ID); err != nil {
			return err
		}
	}
	return nil
}

func (f *captureComposeEffects) restoreObserver(ctx context.Context, c captureTransition) error {
	rows, err := f.inventory(ctx, c)
	if err != nil {
		return err
	}
	if err := f.rollbackContinuity(c); err != nil {
		return err
	}
	p, l := f.observer, f.observer.Layout()
	if err := captureWriteFiles(f.observerFiles); err != nil {
		return err
	}
	if err := composeProjectRun(p.composeProject(), composeFile(p), f.out, "up", "-d", "--no-deps", "--force-recreate", "gateway", "sizing-collector"); err != nil {
		return err
	}
	if err := composeProjectRun(p.edgeComposeProject(), edgeComposeFile(l, f.cutover), f.out, "up", "-d", "--force-recreate", "frontdoor", "restoration"); err != nil {
		return err
	}
	if _, err := p.customerReady(f.listen(), 60*time.Second); err != nil {
		return err
	}
	return f.stopRows(ctx, rows, "platform", "postgres")
}

func (f *captureComposeEffects) verifyPreservedEvidence(ctx context.Context, c captureTransition) error {
	rows, err := f.inventory(ctx, c)
	if err != nil {
		return err
	}
	if !f.observerRoute(rows) {
		return errors.New("cannot verify retained evidence before restoring observation")
	}
	if err := f.stopRows(ctx, rows, "platform", "postgres"); err != nil {
		return err
	}
	if err := f.rollbackContinuity(c); err != nil {
		return err
	}
	if err := f.publishPosture(f.observer); err != nil {
		return err
	}
	l := f.observer.Layout()
	return writeFile(filepath.Join(l.captureAttempt(c), "rollback.json"), renderJSON(c.Binding.Targets), 0600, true)
}

// Once the confirmed checkpoint is durable, write the stock metadata used
// by normal apply, prepare and status. Re-execution can repair either write.
func (f *captureComposeEffects) publishPosture(p *Profile) error {
	plan, err := buildPlan(p, p.observing())
	if err != nil {
		return err
	}
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return err
	}
	owned, err := LoadOwned(p)
	if err != nil {
		return err
	}
	owned.Activation, owned.ObservationStart, owned.ObservationStore = p.activation, p.observationStart, p.observationStore
	owned.PlanDigest, owned.ProfileDigest, owned.Artifacts = plan.Digest, p.Digest(), plan.Artifacts
	cp.Activation, cp.ObservationStart, cp.ObservationStore = p.activation, p.observationStart, p.observationStore
	cp.PlanDigest, cp.ReviewedDigest = plan.Digest, plan.Digest
	cp.PlatformInputs = p.platformInputsDigest()
	cp.Phase = PhasePrepared
	if cp.CutoverDone {
		cp.Phase = PhaseCutover
	}
	if err := writeFile(filepath.Join(p.Layout().Root, "plan.json"), renderJSON(plan), 0600, true); err != nil {
		return err
	}
	if err := saveOwned(p, owned); err != nil {
		return err
	}
	return cp.save(p)
}
