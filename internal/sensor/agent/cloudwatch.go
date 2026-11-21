package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/sensor/cloudwatch"
	"github.com/drost-ai/sentry/internal/sensor/k8saudit"
	"github.com/drost-ai/sentry/internal/sensor/spool"
)

// cloudWatchHook names the provider read in audit records.
const cloudWatchHook = "cloudwatch_logs:" + cloudwatch.APIVersion + ".FilterLogEvents"

// cloudWatchWhy is the audit plane's standing statement on EKS: the
// provider delivers late and keeps no loss account, so loss is never known.
const cloudWatchWhy = "CloudWatch Logs delivery is best-effort and delayed by the provider; it reports no loss"

// followCloudWatch reads EKS API server audit events from the designated
// CloudWatch Logs group (cluster scope). Each poll's records are committed
// with the reader's checkpoint in one spool transaction, and the reader
// adopts the checkpoint only then, so it never passes evidence that is not
// durable here; after a restart, the overlap window is read again and
// provider events already delivered are dropped by their IDs.
func (a *Agent) followCloudWatch(ctx context.Context) {
	const cursorName = "cloudwatch-audit"
	cw := a.cfg.Audit.CloudWatch
	omitted := func(stage string) bool { return slices.Contains(a.cfg.Audit.OmitStages, stage) }
	tracker := k8saudit.NewTracker(!omitted(contract.AuditStageReceived) && !omitted(contract.AuditStageComplete))
	// Later stages can arrive as late as the delivery window allows.
	tracker.Wait = k8saudit.StageWait + cw.overlap()
	a.mu.Lock()
	a.stats[contract.PlaneAudit].uncertain = true
	a.mu.Unlock()
	var reader *cloudwatch.Reader
	var client *cloudwatch.Client
	for ctx.Err() == nil {
		// Checkpoint reloads must share the same provider request budget.
		if client == nil {
			creds, err := cloudwatch.NewProvider(cw.Credentials, cw.Region, &http.Client{Timeout: 30 * time.Second})
			if err != nil {
				a.setAuditSource(contract.SourceUnavailable, "cloudwatch credentials: "+err.Error())
				sleepCtx(ctx, cw.poll())
				continue
			}
			client = &cloudwatch.Client{Region: cw.Region, Endpoint: cw.Endpoint, Creds: creds, RequestsPerSecond: cw.rate(), HTTP: &http.Client{Timeout: 60 * time.Second}}
		}
		if reader == nil {
			cursor, cursorErr := a.readSourceCursor(cursorName)
			if cursorErr != nil {
				a.setAuditSource(contract.SourceUnavailable, "cloudwatch checkpoint unavailable: "+cursorErr.Error())
				sleepCtx(ctx, cw.poll())
				continue
			}
			r, err := cloudwatch.NewReader(cloudwatch.Config{LogGroup: cw.LogGroup, StreamPrefix: cw.StreamPrefix, Overlap: cw.overlap(), MaxPages: cw.MaxPagesPerPoll}, client, cursor)
			if r == nil {
				a.setAuditSource(contract.SourceUnavailable, "cloudwatch reader: "+err.Error())
				sleepCtx(ctx, cw.poll())
				continue
			}
			if err != nil {
				now := a.clock()
				a.noteGap(contract.PlaneAudit, contract.GapSourceUnavailable, now, now, 0, false,
					"CloudWatch checkpoint not usable ("+err.Error()+"): reading restarts one overlap window back; earlier events may be missing")
			}
			reader = r
		}
		res, err := reader.Poll(ctx, a.clock())
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			a.cloudWatchFailed(err)
			sleepCtx(ctx, cw.poll())
			continue
		}
		observed := a.clock()
		in := make([]auditInput, 0, len(res.Events))
		for _, e := range res.Events {
			if a.observation != nil && e.Time.Before(a.observation.started) {
				continue
			}
			available := e.Available.UTC()
			in = append(in, auditInput{data: e.Message, whole: true, available: &available,
				provider: &contract.ProviderDelivery{Service: "cloudwatch_logs", Region: cw.Region, LogGroup: cw.LogGroup, LogStream: e.Stream, EventID: e.ID}})
		}
		recs, stagesRead := a.mapAuditInputs(in, observed, tracker, "sentry-cloudwatch", cloudWatchHook)
		if res.BeyondOverlap > 0 {
			a.noteGap(contract.PlaneAudit, contract.GapTransportLoss, res.WindowStart, res.WindowEnd, 0, false,
				fmt.Sprintf("CloudWatch made %d events available up to %s after their time, beyond the %s overlap window: events delivered that late after the window passed are not read",
					res.BeyondOverlap, res.MaxDelay.Round(time.Second), cw.overlap()))
		}
		if res.SeenTruncated {
			now := a.clock()
			a.noteGap(contract.PlaneAudit, contract.GapTransportLoss, now, now, 0, false, "CloudWatch deduplication bound reached: a provider repeat of the oldest events may be recorded twice")
		}
		if err := a.commit(ctx, recs, spool.Changes{Cursors: map[string][]byte{cursorName: res.Checkpoint}}); err != nil {
			// Re-open from the committed checkpoint: the events are read
			// again, and the tracker has not observed their stages.
			reader = nil
			continue
		}
		reader.Commit(res)
		for _, st := range stagesRead {
			tracker.Observe(st)
		}
		if n, first, last, dropped := tracker.Missing(); n > 0 || dropped > 0 {
			if n > 0 {
				a.noteGap(contract.PlaneAudit, contract.GapAuditStageMissing, first, last, int64(n), true,
					"requests delivered at RequestReceived with no later stage within "+tracker.Wait.String()+" of API server time")
			}
			if dropped > 0 {
				now := a.clock()
				a.noteGap(contract.PlaneAudit, contract.GapAuditStageMissing, now, now, 0, false, "open requests beyond the tracking bound: their later stages were not checked")
			}
		}
		why := cloudWatchWhy
		if st := client.Stats(); st.Throttled > 0 {
			why += fmt.Sprintf("; throttled %d times since start", st.Throttled)
		}
		a.setAuditSource(contract.SourceAvailable, why)
		if a.observation != nil {
			// The provider does not attest complete delivery; a zero
			// count from this path cannot establish a quiet minute.
			a.observation.coverage(contract.PlaneAudit, coverageUnavailable, 0)
		}
		if res.Complete {
			sleepCtx(ctx, cw.poll())
		}
	}
}

// cloudWatchFailed states a failed poll on the audit plane: a refusal is
// denied (the reason names it), a missing group unavailable, anything
// else (throttling beyond the retry budget, the network) degraded while
// the next poll retries from the committed checkpoint.
func (a *Agent) cloudWatchFailed(err error) {
	var ae *cloudwatch.APIError
	switch {
	case errors.As(err, &ae) && (ae.Type == "AccessDeniedException" || ae.Type == "UnrecognizedClientException" || ae.Type == "InvalidSignatureException" || ae.Status == http.StatusForbidden):
		a.setAuditSource(contract.SourceDenied, bound("cloudwatch logs: "+ae.Type+": "+ae.Message, 256))
	case errors.As(err, &ae) && ae.Type == "ResourceNotFoundException":
		a.setAuditSource(contract.SourceUnavailable, "cloudwatch logs: the log group does not exist (is the cluster's audit logging enabled?)")
		if a.observation != nil {
			a.observation.coverage(contract.PlaneAudit, coverageMissing, 0)
		}
	default:
		a.setAuditSource(contract.SourceDegraded, "cloudwatch logs poll failed, retrying from the committed checkpoint: "+bound(err.Error(), 200))
	}
	a.log.Warn("cloudwatch poll failed", "error", err.Error())
}

func bound(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
