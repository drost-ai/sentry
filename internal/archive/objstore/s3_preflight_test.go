package objstore_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/fixture"
)

func preflightClient(server *httptest.Server) *objstore.S3 {
	cfg := aws.Config{Region: "us-test-1", HTTPClient: server.Client(), RetryMaxAttempts: 1,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "preflight", SecretAccessKey: "fixture-secret"}, nil
		})}
	return objstore.NewS3(cfg, "archive", "inst/", server.URL)
}

func TestS3PreflightReportsLockDefaultsAndEncryption(t *testing.T) {
	for _, tc := range []struct {
		name       string
		bucket     fixture.ObjectStoreBucket
		retention  *objstore.DefaultRetention
		encryption objstore.BucketEncryption
	}{
		{name: "default-sse-s3", encryption: objstore.BucketEncryption{Algorithm: "AES256"}},
		{name: "governance-days", bucket: fixture.ObjectStoreBucket{ObjectLock: true, DefaultRetention: &fixture.ObjectStoreDefaultRetention{Mode: "GOVERNANCE", Days: 7}}, retention: &objstore.DefaultRetention{Mode: "GOVERNANCE", Days: 7}, encryption: objstore.BucketEncryption{Algorithm: "AES256"}},
		{name: "kms-years-event-hold", bucket: fixture.ObjectStoreBucket{ObjectLock: true, DefaultRetention: &fixture.ObjectStoreDefaultRetention{Mode: "COMPLIANCE", Years: 2, EventHold: &fixture.ObjectStoreEventHold{Days: 3}}, Encryption: "aws:kms", EncryptionKeyID: "configured-bucket-key", BucketKeyEnabled: true, BlockedEncryptionTypes: []string{"SSE-C"}}, retention: &objstore.DefaultRetention{Mode: "COMPLIANCE", Years: 2, EventHold: &objstore.EventHoldDuration{Days: 3}}, encryption: objstore.BucketEncryption{Algorithm: "aws:kms", KMSKeyID: "configured-bucket-key", BucketKey: true, BlockedTypes: []string{"SSE-C"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bucket := tc.bucket
			bucket.Name, bucket.Versioning = "archive", "Enabled"
			fx, err := fixture.NewObjectStore(fixture.ObjectStoreConfig{Format: fixture.ObjectStoreFormat, Region: "us-test-1", Buckets: []fixture.ObjectStoreBucket{bucket}, Credentials: []fixture.ObjectStoreCredential{{AccessKey: "preflight", SecretKey: "fixture-secret", Prefix: "inst/", Allow: []string{"s3:GetBucketVersioning", "s3:GetLifecycleConfiguration", "s3:GetBucketObjectLockConfiguration", "s3:GetEncryptionConfiguration"}}}})
			if err != nil {
				t.Fatal(err)
			}
			var writes atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					writes.Add(1)
				}
				fx.ServeHTTP(w, r)
			}))
			defer server.Close()
			report, err := preflightClient(server).Preflight(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if report.ObjectLock != bucket.ObjectLock || !reflect.DeepEqual(report.DefaultRetention, tc.retention) || !report.EncryptionKnown || !reflect.DeepEqual(report.Encryption, []objstore.BucketEncryption{tc.encryption}) {
				t.Fatalf("provider configuration lost: %+v", report)
			}
			if writes.Load() != 0 {
				t.Fatal("preflight attempted provider mutation")
			}
		})
	}
}

func TestS3PreflightRefusesUnreadableOrMissingConfiguration(t *testing.T) {
	for _, fault := range []string{"encryption-denied", "encryption-empty", "encryption-algorithm-missing", "object-lock-empty"} {
		t.Run(fault, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					t.Error("preflight attempted provider mutation")
				}
				q := r.URL.Query()
				switch {
				case q.Has("versioning"):
					fmt.Fprint(w, "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")
				case q.Has("lifecycle"):
					w.WriteHeader(404)
					fmt.Fprint(w, "<Error><Code>NoSuchLifecycleConfiguration</Code></Error>")
				case q.Has("object-lock"):
					if fault == "object-lock-empty" {
						fmt.Fprint(w, "<ObjectLockConfiguration/>")
						return
					}
					w.WriteHeader(404)
					fmt.Fprint(w, "<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>")
				case q.Has("encryption"):
					switch fault {
					case "encryption-denied":
						w.WriteHeader(403)
						fmt.Fprint(w, "<Error><Code>AccessDenied</Code></Error>")
					case "encryption-algorithm-missing":
						fmt.Fprint(w, "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault/></Rule></ServerSideEncryptionConfiguration>")
					default:
						fmt.Fprint(w, "<ServerSideEncryptionConfiguration/>")
					}
				default:
					t.Error("unexpected preflight request")
					w.WriteHeader(400)
				}
			}))
			defer server.Close()
			report, err := preflightClient(server).Preflight(context.Background())
			if err == nil || report.EncryptionKnown {
				t.Fatalf("incomplete configuration accepted: %+v %v", report, err)
			}
		})
	}
}
