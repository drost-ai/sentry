//go:build awsqual

// Package awsqual holds the E03 SC-17 provider qualification against real
// Amazon S3 and AWS KMS. It compiles only with the awsqual build tag, and
// runs only through scripts/qualify-aws-provider.sh with a complete,
// confirmed authorization (docs/aws-environment-plan.md). Every object it
// writes is under bucket/<prefix><run-id>/; its last step deletes them with
// the retention deleter role and lists the prefix empty.
package awsqual_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/archive/objstore/objstoretest"
	"github.com/drost-ai/sentry/internal/awsconf"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/keys/awskms"
)

type authorization struct {
	AccountID       string  `json:"account_id"`
	Region          string  `json:"region"`
	Bucket          string  `json:"bucket"`
	Prefix          string  `json:"prefix"`
	KMSKeyARN       string  `json:"kms_key_arn"`
	DeniedKMSKeyARN string  `json:"denied_kms_key_arn"`
	LockBucket      string  `json:"lock_bucket"`
	WriterRoleARN   string  `json:"writer_role_arn"`
	ReaderRoleARN   string  `json:"reader_role_arn"`
	DeleterRoleARN  string  `json:"deleter_role_arn"`
	ObserverRoleARN string  `json:"observer_role_arn"`
	SpendCeilingUSD float64 `json:"spend_ceiling_usd"`
}

var (
	ctx    = context.Background()
	auth   authorization
	runID  string
	report string
)

func TestMain(m *testing.M) {
	path, run := os.Getenv("SENTRY_AWS_QUALIFICATION_AUTH"), os.Getenv("SENTRY_AWS_QUALIFICATION_RUN")
	if path == "" || run == "" {
		fmt.Fprintln(os.Stderr, "awsqual runs only through scripts/qualify-aws-provider.sh with a confirmed authorization")
		os.Exit(2)
	}
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &auth)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "authorization:", err)
		os.Exit(2)
	}
	runID, report = run, os.Getenv("SENTRY_AWS_QUALIFICATION_REPORT")
	code := m.Run()
	if err := cleanup(); err != nil {
		fmt.Fprintln(os.Stderr, "CLEANUP FAILED:", err)
		code = 1
	}
	os.Exit(code)
}

// prefix is this run's object prefix inside the authorized prefix.
func prefix(sub string) string { return auth.Prefix + runID + "/" + sub }

func load(t testing.TB, role string) awsconf.Settings {
	return awsconf.Settings{Region: auth.Region, CredentialsFrom: awsconf.SourceDefault, RoleARN: role}
}

func store(t testing.TB, role, sub string) objstore.Store {
	t.Helper()
	cfg, err := awsconf.Load(ctx, load(t, role), nil)
	if err != nil {
		t.Fatal(err)
	}
	return objstore.NewS3(cfg, auth.Bucket, prefix(sub), "")
}

func kms(t testing.TB, role, key string) keys.Provider {
	t.Helper()
	cfg, err := awsconf.Load(ctx, load(t, role), nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := awskms.New(cfg, key, "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func record(name string, v any) {
	if report == "" {
		return
	}
	data, _ := json.MarshalIndent(v, "", "  ")
	os.WriteFile(filepath.Join(report, name+".json"), data, 0o600)
}

// E03-A43: the shared object-store contract (conditional create, exact
// versions, checksums, multipart, ranged reads, role separation) holds on
// Amazon S3 with the least-privilege roles.
func TestObjectStoreContractOnS3(t *testing.T) {
	n := 0
	objstoretest.Run(t, func(t *testing.T) objstoretest.Roles {
		n++
		sub := fmt.Sprintf("conformance-%d/", n)
		return objstoretest.Roles{Writer: store(t, auth.WriterRoleARN, sub), Reader: store(t, auth.ReaderRoleARN, sub), Deleter: store(t, auth.DeleterRoleARN, sub)}
	})
}

// E03-A43: bucket preflight reports versioning, lifecycle and lock
// settings; an incompatible bucket would be refused.
func TestBucketPreflight(t *testing.T) {
	rep, err := store(t, auth.WriterRoleARN, "").Preflight(ctx)
	if err != nil {
		t.Fatal(err)
	}
	problems := archive.CheckBucket(rep, prefix(""))
	record("preflight", map[string]any{"report": rep, "problems": problems})
	if len(problems) > 0 {
		t.Fatalf("the authorized bucket is incompatible: %v", problems)
	}
}

// E03-A43/A44: KMS data keys are bound to their context; the reader role
// can only decrypt; a key the role may not use is key_unavailable, and
// recovery is using an authorized key again.
func TestKMSKeysAndDenial(t *testing.T) {
	b := keys.Binding{Installation: "sentry-e03-qual", Target: "qual", Class: "routine", Unit: runID, Format: "drost.sentry.archive-segment.v1"}
	writer := kms(t, auth.WriterRoleARN, auth.KMSKeyARN)
	dek, wrapped, err := writer.GenerateDataKey(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := kms(t, auth.ReaderRoleARN, auth.KMSKeyARN).Unwrap(ctx, wrapped, b)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("reader unwrap: %v", err)
	}
	other := b
	other.Unit = runID + "-other"
	if _, err := writer.Unwrap(ctx, wrapped, other); err == nil {
		t.Fatal("a data key unwrapped under another binding")
	}
	if _, _, err := kms(t, auth.ReaderRoleARN, auth.KMSKeyARN).GenerateDataKey(ctx, b); !keys.IsUnavailable(err) {
		t.Fatalf("reader generating a data key: %v", err)
	}
	if _, _, err := kms(t, auth.WriterRoleARN, auth.DeniedKMSKeyARN).GenerateDataKey(ctx, b); !keys.IsUnavailable(err) {
		t.Fatalf("denied key: %v", err)
	}
	if _, _, err := writer.GenerateDataKey(ctx, b); err != nil {
		t.Fatalf("recovery with the authorized key: %v", err)
	}
}

// E03-A44: roles cannot step outside their authority: the writer cannot
// delete history, the reader cannot write, the deleter cannot read.
func TestRoleSeparation(t *testing.T) {
	w, r, d := store(t, auth.WriterRoleARN, "roles/"), store(t, auth.ReaderRoleARN, "roles/"), store(t, auth.DeleterRoleARN, "roles/")
	data := []byte("role separation " + runID)
	v, err := w.PutIfAbsent(ctx, "obj", bytes.NewReader(data), int64(len(data)), objstore.Checksum(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.DeleteVersion(ctx, "obj", v.VersionID); !errors.Is(err, objstore.ErrDenied) {
		t.Fatalf("writer deleting a version: %v", err)
	}
	if _, err := r.PutIfAbsent(ctx, "other", bytes.NewReader(data), int64(len(data)), objstore.Checksum(data)); !errors.Is(err, objstore.ErrDenied) {
		t.Fatalf("reader writing: %v", err)
	}
	if _, err := d.GetRange(ctx, "obj", v.VersionID, 0, 4); !errors.Is(err, objstore.ErrDenied) {
		t.Fatalf("deleter reading: %v", err)
	}
	outside := objstore.NewS3(mustCfg(t, auth.WriterRoleARN), auth.Bucket, "outside-"+runID+"/", "")
	if _, err := outside.PutIfAbsent(ctx, "x", bytes.NewReader(data), int64(len(data)), objstore.Checksum(data)); !errors.Is(err, objstore.ErrDenied) {
		t.Fatalf("writer outside its prefix: %v", err)
	}
	record("roles", map[string]string{"object_version": v.VersionID, "result": "writer cannot delete, reader cannot write, deleter cannot read, writer cannot leave its prefix"})
}

func mustCfg(t testing.TB, role string) aws.Config {
	t.Helper()
	c, err := awsconf.Load(ctx, load(t, role), nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// cleanup deletes every version under the run prefix with the deleter
// role, aborts incomplete uploads under it, and checks it is empty.
func cleanup() error {
	cfg, err := awsconf.Load(ctx, awsconf.Settings{Region: auth.Region, CredentialsFrom: awsconf.SourceDefault, RoleARN: auth.DeleterRoleARN}, nil)
	if err != nil {
		return err
	}
	d := objstore.NewS3(cfg, auth.Bucket, prefix(""), "")
	wcfg, err := awsconf.Load(ctx, awsconf.Settings{Region: auth.Region, CredentialsFrom: awsconf.SourceDefault, RoleARN: auth.WriterRoleARN}, nil)
	if err != nil {
		return err
	}
	w := objstore.NewS3(wcfg, auth.Bucket, prefix(""), "")
	ups, err := w.ListUploads(ctx, "")
	if err != nil {
		return err
	}
	for _, u := range ups {
		if err := w.AbortUpload(ctx, u.Key, u.UploadID); err != nil && !errors.Is(err, objstore.ErrNotFound) {
			return err
		}
	}
	deadline := time.Now().Add(5 * time.Minute)
	for {
		vs, err := d.ListVersions(ctx, "")
		if err != nil {
			return err
		}
		if len(vs) == 0 {
			record("cleanup", map[string]any{"prefix": prefix(""), "remaining_versions": 0})
			return nil
		}
		for _, v := range vs {
			if err := d.DeleteVersion(ctx, v.Key, v.VersionID); err != nil && !errors.Is(err, objstore.ErrNotFound) {
				return fmt.Errorf("deleting %s@%s: %w", v.Key, v.VersionID, err)
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d versions remain under %s", len(vs), prefix(""))
		}
	}
}
