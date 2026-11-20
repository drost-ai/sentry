package localctl

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform/sizing/contract"
	"github.com/drost-ai/sentry/internal/release"
)

func readSizingInput(path string) (json.RawMessage, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, sizingcontract.DocumentMaxBytes+1))
	if err != nil || len(raw) > sizingcontract.DocumentMaxBytes || !json.Valid(raw) {
		return nil, errors.New("input is unreadable, oversized or invalid JSON")
	}
	return raw, nil
}

func runObservationReport(ctx context.Context, p *Profile, request sizingcontract.ReportRequest) (sizingcontract.Report, error) {
	r, err := p.release()
	if err != nil {
		return sizingcontract.Report{}, err
	}
	if !p.releaseReads(contract.PlatformFeatureIsolatedSizingReport) {
		return sizingcontract.Report{}, errors.New("the installed release does not support isolated sizing reports")
	}
	image, err := release.CheckImage(ctx, r.Runtime)
	if err != nil {
		return sizingcontract.Report{}, err
	}

	var input bytes.Buffer
	encoder := json.NewEncoder(&input)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(request); err != nil {
		return sizingcontract.Report{}, err
	}

	var mount strings.Builder
	fields := csv.NewWriter(&mount)
	if err := fields.Write([]string{"type=bind", "source=" + p.sizingStore(), "target=" + sizingStateInContainer, "readonly"}); err != nil {
		return sizingcontract.Report{}, err
	}
	fields.Flush()
	args := []string{"run", "--rm", "--interactive", "--pull=never", "--network=none", "--read-only",
		"--cap-drop=ALL", "--security-opt=no-new-privileges", "--label", "drost.sentry.sizing.report=" + p.Installation, "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"--mount", strings.TrimSuffix(mount.String(), "\n"), "--entrypoint", "/sentry/sentry-platform"}
	if group := p.Customer.cgroupParent(); group != "" {
		args = append(args, "--cgroup-parent", group)
	}
	args = append(args, image.ImageID, "sizing-report", "-state-dir", sizingStateInContainer, "-request-stdin")
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = &input
	// Docker forwards the signal to the report worker, which cancels the
	// store scan and exits through its normal read-only cleanup.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	raw, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) != 0 {
			return sizingcontract.Report{}, fmt.Errorf("isolated sizing report: %w: %s", err, strings.TrimSpace(string(exit.Stderr)))
		}
		return sizingcontract.Report{}, fmt.Errorf("isolated sizing report: %w", err)
	}
	report, err := decodeActivationReport(bytes.NewReader(raw))
	if err != nil {
		return sizingcontract.Report{}, err
	}
	if !report.GeneratedAt.Equal(request.GeneratedAt) || report.Installation != request.Plan.Installation {
		return sizingcontract.Report{}, errors.New("isolated sizing report differs from its request")
	}
	return report, nil
}
