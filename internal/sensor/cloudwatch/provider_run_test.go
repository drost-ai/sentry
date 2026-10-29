package cloudwatch_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/sensor/cloudwatch"
)

// TestEKSAuditProviderRun is the KS-18 real-account runner. It is skipped
// unless SENTRY_E05_EKS_REPORT names the report file, and it must only be
// run under the owner's written authorization for the named account,
// region and log groups (docs/kubernetes-sensors.md, "EKS audit").
//
//	SENTRY_E05_EKS_REPORT          report path (JSON, retained on failure too)
//	SENTRY_E05_EKS_REGION          region
//	SENTRY_E05_EKS_LOG_GROUP       the designated group (/aws/eks/<cluster>/cluster)
//	SENTRY_E05_EKS_NEGATIVE_GROUP  a group the reader role must not read
//	SENTRY_E05_EKS_CREDENTIALS     web_identity | container | environment
//	SENTRY_E05_EKS_MINUTES         polling duration (default 10)
//	SENTRY_E05_EKS_RPS             request budget (default 0.5)
//	SENTRY_E05_EKS_MAX_REQUESTS    hard request cap for the whole run (default 600)
//
// It reads only: a negative scope check (the other group must answer
// AccessDeniedException), polling with the production reader, a restart
// from the committed checkpoint halfway, and a final re-scan of the
// settled window to count events the polling run never delivered. No
// credential, message body or event content is written to the report.
func TestEKSAuditProviderRun(t *testing.T) {
	dst := os.Getenv("SENTRY_E05_EKS_REPORT")
	if dst == "" {
		t.Skip("set SENTRY_E05_EKS_REPORT (and the authorized scope) to run the KS-18 provider check")
	}
	env := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	region, group, negative := env("SENTRY_E05_EKS_REGION", ""), env("SENTRY_E05_EKS_LOG_GROUP", ""), env("SENTRY_E05_EKS_NEGATIVE_GROUP", "")
	minutes, _ := strconv.Atoi(env("SENTRY_E05_EKS_MINUTES", "10"))
	rps, _ := strconv.ParseFloat(env("SENTRY_E05_EKS_RPS", "0.5"), 64)
	maxReq, _ := strconv.Atoi(env("SENTRY_E05_EKS_MAX_REQUESTS", "600"))
	report := map[string]any{"format": "drost.sentry.e05-eks-audit-run.v1", "region": region, "log_group": group, "negative_group": negative,
		"minutes": minutes, "requests_per_second": rps, "max_requests": maxReq, "started_at": time.Now().UTC()}
	write := func() {
		out, _ := json.MarshalIndent(report, "", "  ")
		os.WriteFile(dst, append(out, '\n'), 0o600)
	}
	defer write()
	if region == "" || group == "" || negative == "" || minutes <= 0 || rps <= 0 || rps > 5 || maxReq <= 0 {
		report["error"] = "incomplete or out-of-bounds scope"
		t.Fatal(report["error"])
	}
	creds, err := cloudwatch.NewProvider(env("SENTRY_E05_EKS_CREDENTIALS", cloudwatch.CredsWebIdentity), region, nil)
	if err != nil {
		report["error"] = err.Error()
		t.Fatal(err)
	}
	client := &cloudwatch.Client{Region: region, Creds: creds, RequestsPerSecond: rps}
	ctx := context.Background()
	capped := func() bool { return client.Stats().Requests >= int64(maxReq) }

	// Negative scope: the role must not read another group.
	_, err = client.FilterLogEvents(ctx, cloudwatch.FilterInput{LogGroupName: negative, StartTime: time.Now().Add(-time.Minute).UnixMilli(), EndTime: time.Now().UnixMilli(), Limit: 1})
	var ae *cloudwatch.APIError
	report["negative_scope"] = map[string]any{"denied": errors.As(err, &ae) && ae.Type == "AccessDeniedException", "error_type": typeOf(err)}

	cfg := cloudwatch.Config{LogGroup: group, Overlap: 10 * time.Minute, Lookback: 15 * time.Minute}
	r, err := cloudwatch.NewReader(cfg, client, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	delivered := map[string]bool{}
	var providerDelay, receiptDelay []float64
	var polls []map[string]any
	var checkpoint []byte
	restarted := false
	for time.Since(start) < time.Duration(minutes)*time.Minute && !capped() {
		if !restarted && time.Since(start) > time.Duration(minutes)*time.Minute/2 {
			// Checkpoint recovery: a fresh reader from the last commit.
			if r, err = cloudwatch.NewReader(cfg, client, checkpoint); err != nil {
				report["restart_error"] = err.Error()
				t.Fatal(err)
			}
			restarted = true
		}
		res, err := r.Poll(ctx, time.Now())
		received := time.Now()
		if err != nil {
			polls = append(polls, map[string]any{"at": received.UTC(), "error_type": typeOf(err)})
			time.Sleep(10 * time.Second)
			continue
		}
		dups := 0
		for _, e := range res.Events {
			if delivered[e.ID] {
				dups++
			}
			delivered[e.ID] = true
			providerDelay = append(providerDelay, e.Available.Sub(e.Time).Seconds())
			receiptDelay = append(receiptDelay, received.Sub(e.Available).Seconds())
		}
		polls = append(polls, map[string]any{"at": received.UTC(), "events": len(res.Events), "pages": res.Pages, "complete": res.Complete, "overlap_rereads": res.Duplicates,
			"delivered_twice": dups, "beyond_overlap": res.BeyondOverlap, "max_delay_s": res.MaxDelay.Seconds(), "after_restart": restarted})
		r.Commit(res)
		checkpoint = res.Checkpoint
		time.Sleep(10 * time.Second)
	}
	end := time.Now()
	// Completeness: re-scan the window that has had a full overlap to
	// settle and count events the polling run never delivered.
	settledEnd := end.Add(-cfg.Overlap)
	missed, scanned, token := 0, 0, ""
	for settledEnd.After(start) && !capped() {
		out, err := client.FilterLogEvents(ctx, cloudwatch.FilterInput{LogGroupName: group, LogStreamNamePrefix: cloudwatch.DefaultStreamPrefix,
			StartTime: start.UnixMilli(), EndTime: settledEnd.UnixMilli(), NextToken: token, Limit: 1000})
		if err != nil {
			report["rescan_error_type"] = typeOf(err)
			break
		}
		for _, e := range out.Events {
			scanned++
			if !delivered[e.EventID] {
				missed++
			}
		}
		if out.NextToken == "" || out.NextToken == token {
			break
		}
		token = out.NextToken
	}
	st := client.Stats()
	report["polls"] = polls
	report["delivered_events"] = len(delivered)
	report["provider_delay_s"] = quantiles(providerDelay)
	report["receipt_after_availability_s"] = quantiles(receiptDelay)
	report["rescan"] = map[string]any{"window_start": start.UTC(), "window_end": settledEnd.UTC(), "scanned": scanned, "never_delivered": missed}
	report["requests"] = map[string]any{"total": st.Requests, "throttled": st.Throttled, "retried": st.Retried, "failed": st.Failed, "capped": capped()}
	report["ended_at"] = end.UTC()
	if !report["negative_scope"].(map[string]any)["denied"].(bool) {
		t.Error("the reader role could read a group outside its scope (or the check failed)")
	}
	if missed > 0 {
		t.Errorf("%d events in the settled window were never delivered", missed)
	}
}

func typeOf(err error) string {
	var ae *cloudwatch.APIError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &ae):
		return ae.Type
	}
	return "transport"
}

func quantiles(xs []float64) map[string]float64 {
	if len(xs) == 0 {
		return nil
	}
	sort.Float64s(xs)
	at := func(p float64) float64 { return xs[min(len(xs)-1, int(p*float64(len(xs)-1)+0.5))] }
	return map[string]float64{"n": float64(len(xs)), "p50": at(0.5), "p95": at(0.95), "p99": at(0.99), "max": xs[len(xs)-1]}
}
