package localctl

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

const captureCredentialTTL = 90 * time.Second

func captureCredentialNote(c captureTransition) string {
	return "internal capture verification " + c.reviewID()
}

func captureVerificationGrant(g contract.Grant, c captureTransition, target string) bool {
	return g.Note == captureCredentialNote(c) && slices.Equal(g.Targets, []string{target}) &&
		len(g.Modes) == 0 && (len(g.Capabilities) == 0 || slices.Equal(g.Capabilities, []string{contract.CapRetentionAdminister})) &&
		g.ValidUntil != nil && g.ValidUntil.After(g.IssuedAt) && g.ValidUntil.Sub(g.IssuedAt) <= captureCredentialTTL
}

// Use a one-target, expiring principal for public data and retention APIs.
// The token remains in this call. Revocation also runs if the caller's
// context has expired.
func (f *captureComposeEffects) withCaptureCredential(ctx context.Context, c captureTransition, role string, use func(*apiclient.Client) error) (result error) {
	admin, err := f.active.adminClient()
	if err != nil {
		return err
	}
	var credential contract.IssuedCredential
	request := contract.CreatePrincipalRequest{Name: "capture-" + role + "-" + nonce(), Role: role}
	if err := admin.Do(ctx, http.MethodPost, "/v1/admin/principals", request, &credential); err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := admin.Do(cleanup, http.MethodPost, "/v1/admin/principals/"+credential.Principal.PrincipalID+"/revoke",
			contract.RevokeRequest{Reason: "capture verification completed"}, nil)
		result = errors.Join(result, err)
	}()
	expires := time.Now().UTC().Add(captureCredentialTTL)
	spec := contract.GrantSpec{Principal: credential.Principal.PrincipalID, Targets: []string{f.active.Target.ID},
		ValidUntil: &expires, Note: captureCredentialNote(c),
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 1, OnInsufficientBaseline: "deny",
			MinEvidenceDurability: "local_durable", MaxEvidenceAgeSeconds: 1, MaxPredicateConditions: 1}}
	if role == contract.RoleCustodian {
		spec.Capabilities = []string{contract.CapRetentionAdminister}
	}
	var grant contract.Grant
	if err := admin.Do(ctx, http.MethodPost, "/v1/admin/grants", spec, &grant); err != nil {
		return err
	}
	if !contract.ValidID("gr", grant.GrantID) {
		return errors.New("platform did not return a capture verification grant identity")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := admin.Do(cleanup, http.MethodPost, "/v1/admin/grants/"+grant.GrantID+"/revoke",
			contract.RevokeRequest{Reason: "capture verification completed"}, nil)
		result = errors.Join(result, err)
	}()
	if !captureVerificationGrant(grant, c, f.active.Target.ID) || grant.Principal != credential.Principal.PrincipalID {
		return errors.New("platform returned a different capture verification grant")
	}
	return use(apiclient.New(f.active.Addresses().HostPlatformURL, credential.Token, nil))
}

func (f *captureComposeEffects) captureRetention(ctx context.Context, c captureTransition, provision bool) (contract.RetentionPolicy, error) {
	var policy contract.RetentionPolicy
	err := f.withCaptureCredential(ctx, c, contract.RoleCustodian, func(client *apiclient.Client) error {
		target := f.active.Target.ID
		path := "/v1/retention/policies/" + target
		var scope contract.RetentionScope
		if err := client.Do(ctx, http.MethodGet, "/v1/retention/scope?target="+url.QueryEscape(target), nil, &scope); err != nil {
			return err
		}
		if scope.Installation != c.Installation || scope.CatalogID == "" || scope.ArchiveBucket != "" || scope.ArchivePrefix != "" {
			return errors.New("capture retention scope differs from the installed catalog and local archive")
		}
		var health contract.Health
		if err := client.Do(ctx, http.MethodGet, "/v1/health", nil, &health); err != nil {
			return err
		}
		if !slices.ContainsFunc(health.Components, func(component contract.ComponentHealth) bool {
			return component.Component == "archive" && component.Status == "ok"
		}) {
			return errors.New("capture retention requires the staged local archive to be healthy")
		}
		if err := client.Do(ctx, http.MethodGet, path, nil, &policy); err != nil {
			if !provision || apiclient.Code(err) != contract.ErrNotFound {
				return err
			}
			spec := contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: target, Enabled: true,
				RawSeconds: 3600, DerivedSeconds: 3600, Scope: scope, Note: "reviewed sizing fit " + c.ReviewSHA256}
			var dryRun contract.RetentionPlan
			if err := client.Do(ctx, http.MethodPost, "/v1/retention/plans", contract.RetentionPlanRequest{Policy: spec}, &dryRun); err != nil {
				return err
			}
			impact := dryRun.Impact
			if dryRun.State != "applicable" || dryRun.Policy != spec || !contract.ValidID("rp", dryRun.PlanID) ||
				len(dryRun.Problems) != 0 || impact.Truncated || impact.Scanned != 0 || impact.RawEligible != 0 ||
				impact.DerivedEligible != 0 || impact.Held != 0 || impact.ArchivePending != 0 || impact.Preserved != 0 ||
				slices.ContainsFunc(dryRun.Warnings, func(w string) bool { return strings.Contains(w, "no retention deleter") }) {
				return errors.New("capture retention dry run did not verify an empty, scoped archive and catalog")
			}
			if err := client.Do(ctx, http.MethodPut, path, contract.ApplyRetentionRequest{PlanID: dryRun.PlanID,
				Reason: "operator-confirmed capture activation at the reviewed one-hour horizon"}, &policy); err != nil {
				return err
			}
		}
		if policy.Format != contract.FormatRetentionPolicy || !policy.Enabled || policy.Target != target ||
			policy.Scope != scope || policy.RawSeconds != 3600 || policy.DerivedSeconds != 3600 ||
			policy.Revision < 1 || !contract.ValidID("rp", policy.PlanID) {
			return errors.New("staged capture retention differs from the reviewed one-hour policy")
		}
		return nil
	})
	return policy, err
}
