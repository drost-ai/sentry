//go:build awsqual && awsfault

package awsqual_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/awsconf"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func TestAWSObjectLockBlocksAndResumesRetention(t *testing.T) {
	if os.Getenv("SENTRY_AWS_QUALIFICATION_OWNER_CASE") != "object-lock" {
		t.Skip("requires separately authorized disposable ObjectLock bucket")
	}
	if flag.Lookup("test.run").Value.String() != "^TestAWSObjectLockBlocksAndResumesRetention$" {
		t.Fatal("owner fault must be the sole, exactly selected test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var owner *s3.Client
	if rehearsal == "" {
		data, err := os.ReadFile(os.Getenv("SENTRY_AWS_QUALIFICATION_AUTH"))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != os.Getenv("SENTRY_AWS_QUALIFICATION_CONFIRM") {
			t.Fatal("owner authorization digest mismatch")
		}
		var approval struct {
			OwnerFaults struct {
				ObjectLock       bool   `json:"object_lock"`
				OwnerARN         string `json:"owner_arn"`
				OwnedStack       string `json:"owned_stack"`
				Bucket           string `json:"object_lock_bucket"`
				RetentionSeconds int    `json:"retention_seconds"`
			} `json:"owner_faults"`
		}
		if err = json.Unmarshal(data, &approval); err != nil {
			t.Fatal(err)
		}
		a := approval.OwnerFaults
		if !a.ObjectLock || a.Bucket != auth.Bucket || !strings.HasPrefix(a.Bucket, "sentry-qa-e03-lock-") || a.OwnerARN == "" || a.OwnedStack == "" || a.RetentionSeconds != 90 {
			t.Fatal("explicit disposable-bucket fault authorization missing or changed")
		}
		cfg, err := awsconf.Load(ctx, awsconf.Settings{Region: auth.Region, CredentialsFrom: awsconf.SourceDefault}, &http.Client{Timeout: 30 * time.Second, Transport: meter.Transport("owner", nil)})
		if err != nil {
			t.Fatal(err)
		}
		identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		if err != nil || aws.ToString(identity.Account) != auth.AccountID || aws.ToString(identity.Arn) != a.OwnerARN {
			t.Fatal("owner identity mismatch", err)
		}
		owner = s3.NewFromConfig(cfg)
		tags, err := owner.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{Bucket: aws.String(auth.Bucket), ExpectedBucketOwner: aws.String(auth.AccountID)})
		if err != nil {
			t.Fatal(err)
		}
		owned, synthetic, purpose := false, false, false
		for _, tag := range tags.TagSet {
			owned = owned || aws.ToString(tag.Key) == "drost:qualification" && aws.ToString(tag.Value) == a.OwnedStack
			synthetic = synthetic || aws.ToString(tag.Key) == "drost:synthetic-only" && aws.ToString(tag.Value) == "true"
			purpose = purpose || aws.ToString(tag.Key) == "drost:purpose" && aws.ToString(tag.Value) == "disposable-object-lock-qualification"
		}
		if !owned || !synthetic || !purpose {
			t.Fatal("bucket is not this owned disposable qualification resource")
		}
	}
	w, r, d := s3Store(t, writer, "locked/"), s3Store(t, reader, "locked/"), s3Store(t, deleter, "locked/")
	rep, err := w.Preflight(ctx)
	if err != nil || !rep.ObjectLock || rep.DefaultRetention == nil || rep.DefaultRetention.Mode != "GOVERNANCE" || rep.DefaultRetention.Days != 1 || !rep.EncryptionKnown || len(rep.Encryption) != 1 || rep.Encryption[0].Algorithm != "AES256" {
		t.Fatal("real lock/encryption preflight disagrees with configured profile", rep, err)
	}
	shorten := func(key, version string, until time.Time) {
		t.Helper()
		full := prefix("locked/") + key
		if rehearsal != "" {
			if err := (fixture.Control{URL: rehearsal, Token: "rehearsal-admin-token-0000000"}).Do("POST", "/__fixture/lock", map[string]any{"bucket": auth.Bucket, "key": full, "version": version, "until": until}, nil); err != nil {
				t.Fatal(err)
			}
			return
		}
		before, err := owner.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{Bucket: aws.String(auth.Bucket), Key: aws.String(full), VersionId: aws.String(version), ExpectedBucketOwner: aws.String(auth.AccountID)})
		if err != nil || before.Retention == nil || before.Retention.Mode != types.ObjectLockRetentionModeGovernance || before.Retention.RetainUntilDate == nil || time.Until(*before.Retention.RetainUntilDate) < 20*time.Hour {
			t.Fatal("new synthetic version did not receive the actual default lock", err)
		}
		_, err = owner.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{Bucket: aws.String(auth.Bucket), Key: aws.String(full), VersionId: aws.String(version), BypassGovernanceRetention: aws.Bool(true), ExpectedBucketOwner: aws.String(auth.AccountID), Retention: &types.ObjectLockRetention{Mode: types.ObjectLockRetentionModeGovernance, RetainUntilDate: aws.Time(until)}})
		if err != nil {
			t.Fatal("owner could not set declared bounded synthetic retention", err)
		}
		after, err := owner.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{Bucket: aws.String(auth.Bucket), Key: aws.String(full), VersionId: aws.String(version), ExpectedBucketOwner: aws.String(auth.AccountID)})
		if err != nil || after.Retention == nil || after.Retention.RetainUntilDate == nil || !after.Retention.RetainUntilDate.Equal(until) {
			t.Fatal("actual bounded retention date differs", err)
		}
	}
	waitUntil := func(until time.Time) {
		t.Helper()
		for time.Now().Before(until) {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	// Calibrate ordinary exact-version deletion on the SAME bucket/role.
	body := []byte("synthetic deletion-permission calibration")
	control, err := w.PutIfAbsent(ctx, "seg/control.dsa", bytes.NewReader(body), int64(len(body)), objstore.Checksum(body))
	if err != nil {
		t.Fatal(err)
	}
	calibrationSeconds := 15 * time.Second
	if rehearsal != "" {
		calibrationSeconds = 2 * time.Second
	}
	controlUntil := time.Now().UTC().Add(calibrationSeconds).Truncate(time.Second)
	shorten(control.Key, control.VersionID, controlUntil)
	waitUntil(controlUntil.Add(2 * time.Second))
	if err = d.DeleteVersion(ctx, control.Key, control.VersionID); err != nil {
		t.Fatal("calibration deletion after actual expiry failed", err)
	}
	p := newPipeline(t, "locked/", archive.Config{SegmentMaxAge: time.Second})
	ids := p.commit(2, 4<<10)
	p.archive()
	var seg *archive.Segment
	if err := p.st.View(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, ids[0])
		if err != nil {
			return err
		}
		seg, err = archive.GetSegment(tx, c.SegmentID)
		return err
	}); err != nil || seg == nil {
		t.Fatal("missing committed segment", err)
	}
	seconds := 90 * time.Second
	if rehearsal != "" {
		seconds = 10 * time.Second
	}
	until := time.Now().UTC().Add(seconds).Truncate(time.Second)
	shorten(seg.ObjectKey, seg.VersionID, until)
	shorten(seg.ManifestKey, seg.ManifestVer, until)
	if rehearsal == "" {
		if time.Until(until) < 30*time.Second {
			t.Fatal("lock window became too short before deletion probe")
		}
		_, err := s3.NewFromConfig(mustConfig(t, deleter)).DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(auth.Bucket), Key: aws.String(prefix("locked/") + seg.ObjectKey), VersionId: aws.String(seg.VersionID), BypassGovernanceRetention: aws.Bool(true)})
		var api smithy.APIError
		if err == nil || !errors.As(err, &api) || (api.ErrorCode() != "AccessDenied" && api.ErrorCode() != "AccessDeniedException") {
			t.Fatal("deleter was not explicitly denied governance bypass", err)
		}
	}
	spec := contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: "qual-web", Enabled: true, RawSeconds: 3600, DerivedSeconds: 7200, Scope: p.ret.Scope()}
	plan, err := p.ret.Plan(p.custody, contract.RetentionPlanRequest{Policy: spec})
	if err != nil || plan.State != "applicable" {
		t.Fatal("retention plan failed", err)
	}
	if _, err = p.ret.Apply(p.custody, "qual-web", contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "disposable provider lock qualification"}); err != nil {
		t.Fatal(err)
	}
	p.advance(90 * time.Minute) // Functional policy age only; provider lock uses real wall time.
	runRetention := func() {
		t.Helper()
		if err := p.st.Update(func(tx *store.Tx) error {
			return work.Enqueue(tx, retention.Queue, work.LaneBulk, "t:qual-web", p.now(), nil)
		}); err != nil {
			t.Fatal(err)
		}
		lease, err := work.Acquire(p.st, retention.LeaseName, "retention-qual", 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 100; i++ {
			var items []work.Item
			if err := p.st.View(func(tx *store.Tx) error {
				var err error
				items, err = work.Due(tx, retention.Queue, p.now(), 64)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if len(items) == 0 {
				return
			}
			for _, item := range items {
				if err := p.ret.Handle(ctx, lease, item); err != nil {
					blocked, lookup := p.ret.GetIntent(retention.KindSegment, seg.ID)
					if lookup != nil || blocked == nil || blocked.State != contract.IntentBlocked || blocked.Reason != err.Error() || (!strings.Contains(blocked.Reason, "locked") && !strings.Contains(blocked.Reason, "denied")) {
						t.Fatal("unexpected retention error", err)
					}
					// The production work runner backs off this failed item.
					// This manual one-pass probe stops at the proved block;
					// a later probe explicitly resumes after provider expiry.
					return
				}
			}
		}
		t.Fatal("retention queue stayed due")
	}
	runRetention()
	in, err := p.ret.GetIntent(retention.KindSegment, seg.ID)
	if err != nil || in == nil || in.State != contract.IntentBlocked || (!strings.Contains(in.Reason, "locked") && !strings.Contains(in.Reason, "denied")) {
		t.Fatal("locked deletion was not explicitly blocked", in, err)
	}
	for key, version := range map[string]string{seg.ObjectKey: seg.VersionID, seg.ManifestKey: seg.ManifestVer} {
		if _, err = r.Head(ctx, key, version); err != nil {
			t.Fatal("blocked exact version disappeared", err)
		}
	}
	blockedReason := in.Reason
	waitUntil(until.Add(2 * time.Second))
	deadline := time.Now().Add(30 * time.Second)
	for {
		p.advance(2 * time.Minute)
		runRetention()
		in, err = p.ret.GetIntent(retention.KindSegment, seg.ID)
		if err != nil || in == nil {
			t.Fatal("deletion intent disappeared", err)
		}
		if in.State == contract.IntentDone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("retention did not recover within declared30s after expiry", in)
		}
		time.Sleep(250 * time.Millisecond)
	}
	for key, version := range map[string]string{seg.ObjectKey: seg.VersionID, seg.ManifestKey: seg.ManifestVer} {
		if _, err = r.Head(ctx, key, version); !errors.Is(err, objstore.ErrNotFound) {
			t.Fatal("expired physical version still exists", err)
		}
	}
	record("object-lock-recovery", map[string]any{"result": "PASS", "default_governance_days": 1, "encryption": "AES256", "same_role_same_bucket_delete_calibrated": true, "bypass_permission_denied_checked": rehearsal == "", "blocked_intent_reason": blockedReason, "locked_exact_versions_retained": 2, "actual_retention_until": until, "physical_intent_after_expiry": in.State, "logical_policy_age_advanced_for_functional_fixture": true, "scope": "Owned ObjectLock configuration and physical retention block/recovery only; no aged-capacity or erasure claim"})
}
