package cloudwatch_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/sensor/cloudwatch"
	"github.com/drost-ai/sentry/internal/sensor/cloudwatch/providerrun"
	"github.com/drost-ai/sentry/internal/sensorctl"
)

// TestEKSAuditProviderRun is the KS-18 real-account runner. It runs only
// with the owner's written authorization record, which providerrun
// validates (account, region, cluster, log groups, window, request, time
// and spend bounds, approver) and enforces on every request it sends
// (docs/kubernetes-sensors.md, "EKS audit"):
//
//	SENTRY_E05_EKS_AUTHORIZATION   the authorization record (drost.sentry.e05-eks-authorization.v1)
//	SENTRY_E05_EKS_REPORT          report path (JSON, written on failure too)
//	SENTRY_E05_EKS_KUBECONFIG      the cluster's kubeconfig (JSON), for the run's marker request
//	SENTRY_E05_EKS_CONTEXT         its context (default: current)
//	SENTRY_E05_EKS_CREDENTIALS     web_identity | container | environment (default web_identity)
//
// It reads only: the caller identity, a denied read of the other group,
// one read of an absent ConfigMap through the API server (the run's
// marker, which must arrive as an audit event), polling with the
// production reader with a restart from its checkpoint, and a settled
// re-scan that must hold the marker and no event the run never delivered.
// No credential, message body or event content is written to the report.
func TestEKSAuditProviderRun(t *testing.T) {
	path, dst := os.Getenv("SENTRY_E05_EKS_AUTHORIZATION"), os.Getenv("SENTRY_E05_EKS_REPORT")
	if path == "" || dst == "" {
		t.Skip("set SENTRY_E05_EKS_AUTHORIZATION (an authorization record) and SENTRY_E05_EKS_REPORT to run the KS-18 provider check")
	}
	write := func(v any) {
		out, _ := json.MarshalIndent(v, "", "  ")
		os.WriteFile(dst, append(out, '\n'), 0o600)
	}
	a, err := providerrun.LoadAuthorization(path, time.Now())
	if err != nil {
		write(map[string]any{"format": "drost.sentry.e05-eks-audit-run.v2", "refused": err.Error()})
		t.Fatal(err)
	}
	k, err := sensorctl.LoadKubeconfig(os.Getenv("SENTRY_E05_EKS_KUBECONFIG"), os.Getenv("SENTRY_E05_EKS_CONTEXT"))
	if err != nil {
		write(map[string]any{"format": "drost.sentry.e05-eks-audit-run.v2", "refused": "kubeconfig: " + err.Error()})
		t.Fatal(err)
	}
	kind := os.Getenv("SENTRY_E05_EKS_CREDENTIALS")
	if kind == "" {
		kind = cloudwatch.CredsWebIdentity
	}
	var extra []string
	if u, err := url.Parse(os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI")); err == nil && kind == cloudwatch.CredsContainer {
		extra = append(extra, u.Host)
	}
	rep := providerrun.Run(context.Background(), a, providerrun.Deps{
		Credentials: func(hc *http.Client) (cloudwatch.Provider, error) { return cloudwatch.NewProvider(kind, a.Region, hc) },
		ExtraHosts:  extra,
		Marker: func(ctx context.Context, name string) error {
			// An absent object: the API server answers 404 and audits the
			// request; nothing is created.
			err := k.Get(ctx, "/api/v1/namespaces/default/configmaps/"+name, nil)
			if sensorctl.IsNotFound(err) {
				return nil
			}
			return err
		},
	})
	write(rep)
	if !rep.Passed {
		t.Fatalf("provider run failed: %v", rep.Failures)
	}
}
