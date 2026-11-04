package q01bench

import (
	"context"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestWorkloadUsesPublicRetentionScopeForConfiguredArchive(t *testing.T) {
	for _, mode := range []string{"none", "local", "s3"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("SENTRY_TEST_ARCHIVE", mode)
			cfg, err := loadConfig()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ArchiveMode != mode {
				t.Fatal("archive mode not recorded")
			}
			b := newBench(t, t.TempDir(), cfg)
			if mode == "none" {
				if b.env.Platform.Archive != nil {
					t.Fatal("unexpected archive")
				}
			} else if b.env.Platform.Archive == nil || b.env.Platform.Archive.Kind != mode {
				t.Fatal("configured archive was not installed")
			}
			b.applyRetention()
			var policy contract.RetentionPolicy
			if err := b.custodian.Do(context.Background(), "GET", "/v1/retention/policies/"+testenv.Target, nil, &policy); err != nil {
				t.Fatal(err)
			}
			if !b.retained || !policy.Enabled || policy.Scope.Installation != testenv.Installation || policy.Scope.CatalogID != b.env.Store().CatalogID() {
				t.Fatalf("wrong retention scope: %+v", policy.Scope)
			}
			if mode == "s3" && (policy.Scope.ArchiveBucket == "" || policy.Scope.ArchivePrefix == "") {
				t.Fatal("archive deletion scope was omitted")
			}
		})
	}
}
func TestWorkloadRefusesUnclassifiedArchiveMode(t *testing.T) {
	t.Setenv("SENTRY_TEST_ARCHIVE", "production")
	if _, err := loadConfig(); err == nil {
		t.Fatal("unknown archive mode accepted")
	}
}
