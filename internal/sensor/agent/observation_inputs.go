package agent

import (
	"errors"
	"os"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/sensor/follow"
)

func (a *Agent) readSourceCursor(name string) ([]byte, error) {
	if a.observation != nil {
		return nil, nil
	}
	return a.sp.ReadCursor(name)
}

func (a *Agent) openSource(opts follow.Options, checkpoint *follow.Checkpoint) (*follow.Follower, error) {
	if a.observation != nil {
		opts.LiveOnly = true
	}
	return follow.Open(opts, checkpoint, a.observation == nil)
}

func fileObservationState(path string, err error) string {
	if err == nil {
		var info os.FileInfo
		info, err = os.Stat(path)
		if err == nil {
			if info.Mode().IsRegular() {
				return coverageObserved
			}
			return coverageUnavailable
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		return coverageMissing
	}
	return coverageUnavailable
}

func (a *Agent) observeInventoryState(available bool) {
	state, coverage := contract.SourceAvailable, coverageObserved
	if !available {
		state, coverage = contract.SourceUnavailable, coverageUnavailable
	}
	a.mu.Lock()
	a.inventoryState = state
	a.mu.Unlock()
	a.observation.coverage(contract.PlaneInventory, coverage, 0)
	if !available {
		for _, plane := range []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow, contract.PlaneLog} {
			source, configured := observationSource(a.cfg, plane)
			if configured && source != "" {
				a.observation.coverage(plane, coverageUnavailable, 0)
			}
		}
	}
}

func (a *Agent) inventoryAvailable() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.inventoryState == contract.SourceAvailable
}

func (a *Agent) observeKernelFile(err error) {
	state := fileObservationState(a.cfg.Tetragon.ExportFile, err)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, plane := range []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow} {
		coverage := state
		if coverage == coverageObserved {
			_, policyDown := a.policyDown[plane]
			metricsUnknown := a.cfg.Tetragon.MetricsURL != "" &&
				(!a.collector.OK || a.clock().Sub(a.collectorSeen) > 12*time.Second ||
					a.sourceWhy[plane] == whyMetricsUnreachable)
			if a.inventoryState != contract.SourceAvailable || policyDown || metricsUnknown {
				coverage = coverageUnavailable
			}
		}
		a.observation.coverage(plane, coverage, fileSourceFreshness)
	}
}
