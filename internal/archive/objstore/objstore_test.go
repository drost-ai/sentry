package objstore_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/archive/objstore/objstoretest"
	"github.com/drost-ai/sentry/internal/awsconf"
	"github.com/drost-ai/sentry/internal/fixture"
)

func TestLocalConformance(t *testing.T) {
	objstoretest.Run(t, func(t *testing.T) objstoretest.Roles {
		root := filepath.Join(t.TempDir(), "archive")
		var r objstoretest.Roles
		for _, x := range []struct {
			role objstore.Role
			dst  *objstore.Store
		}{{objstore.RoleWriter, &r.Writer}, {objstore.RoleReader, &r.Reader}, {objstore.RoleDeleter, &r.Deleter}} {
			s, err := objstore.OpenLocal(root, "inst", x.role)
			if err != nil {
				t.Fatal(err)
			}
			*x.dst = s
		}
		return r
	})
}

func TestLocalArchiveIsNotAdopted(t *testing.T) {
	root := filepath.Join(t.TempDir(), "archive")
	if _, err := objstore.OpenLocal(root, "inst", objstore.RoleWriter); err != nil {
		t.Fatal(err)
	}
	if _, err := objstore.OpenLocal(root, "another", objstore.RoleWriter); err == nil {
		t.Fatal("another installation adopted the archive")
	}
	foreign := filepath.Join(t.TempDir(), "foreign")
	os.MkdirAll(filepath.Join(foreign, "objects"), 0o700)
	if _, err := objstore.OpenLocal(foreign, "inst", objstore.RoleWriter); err == nil {
		t.Fatal("an unmarked non-empty directory was adopted")
	}
}

// S3Fixture starts the test-only protocol fixture with a versioned bucket
// and writer, reader and deleter credentials scoped to prefix.
func s3Fixture(t *testing.T) (url string, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "admin"), []byte("adm-token-0000000000000000"), 0o600)
	creds := []fixture.ObjectStoreCredential{
		{AccessKey: "AKIAWRITER", SecretKey: "w-secret", Prefix: "inst/", Allow: []string{"s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts", "s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions", "s3:ListBucketMultipartUploads", "s3:GetBucketVersioning", "s3:GetLifecycleConfiguration", "s3:GetBucketObjectLockConfiguration", "s3:GetEncryptionConfiguration"}},
		{AccessKey: "AKIAREADER", SecretKey: "r-secret", Prefix: "inst/", Allow: []string{"s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions"}},
		{AccessKey: "AKIADELETE", SecretKey: "d-secret", Prefix: "inst/", Allow: []string{"s3:DeleteObjectVersion", "s3:ListBucketVersions"}},
	}
	store, err := fixture.NewObjectStore(fixture.ObjectStoreConfig{Format: fixture.ObjectStoreFormat, Region: "us-test-1", Buckets: []fixture.ObjectStoreBucket{{Name: "archive", Versioning: "Enabled"}},
		Credentials: creds, AdminTokenFile: filepath.Join(dir, "admin")})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(store)
	t.Cleanup(srv.Close)
	files = map[string]string{}
	for _, c := range creds {
		p := filepath.Join(dir, c.AccessKey+".json")
		data, _ := json.Marshal(map[string]string{"access_key_id": c.AccessKey, "secret_access_key": c.SecretKey})
		os.WriteFile(p, data, 0o600)
		files[c.AccessKey] = p
	}
	return srv.URL, files
}

var n int

func TestS3AdapterAgainstProtocolFixture(t *testing.T) {
	objstoretest.Run(t, func(t *testing.T) objstoretest.Roles {
		url, files := s3Fixture(t)
		n++
		prefix := fmt.Sprintf("inst/run%d/", n)
		mk := func(key string) objstore.Store {
			cfg, err := awsconf.Load(context.Background(), awsconf.Settings{Region: "us-test-1", Endpoint: url, CredentialsFrom: awsconf.SourceStaticFile, CredentialsFile: files[key]}, nil)
			if err != nil {
				t.Fatal(err)
			}
			return objstore.NewS3(cfg, "archive", prefix, url)
		}
		return objstoretest.Roles{Writer: mk("AKIAWRITER"), Reader: mk("AKIAREADER"), Deleter: mk("AKIADELETE")}
	})
}
