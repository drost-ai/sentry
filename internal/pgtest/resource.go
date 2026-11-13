package pgtest

import (
	"fmt"
	"os"
)

// resourceProfile optionally binds a diagnostic artifact to one declared
// database resource allocation. This package is test infrastructure, not a
// production configuration override. Durability and isolation stay unchanged.
var resourceProfile string

func ResourceProfile() (string, error) {
	profile := os.Getenv("SENTRY_PGTEST_RESOURCE_PROFILE")
	if resourceProfile != "" {
		if profile != "" && profile != resourceProfile {
			return "", fmt.Errorf("resource profile differs from linked diagnostic profile")
		}
		profile = resourceProfile
	}
	switch profile {
	case "", "default":
		return "default", nil
	case "capacity-4c8g-v1", "capacity-4c8g-v2":
		return profile, nil
	default:
		return "", fmt.Errorf("unknown diagnostic resource profile %q", profile)
	}
}
func resourceSettings() ([]string, error) {
	profile, err := ResourceProfile()
	if err != nil {
		return nil, err
	}
	var args []string
	// One GiB is allocated to PostgreSQL within the combined8GiB container.
	// max_wal_size is a soft threshold, not a disk cap; external guards still
	// enforce the declared run budget. Larger WAL requires recovery qualification.
	switch profile {
	case "capacity-4c8g-v1":
		args = []string{"-c", "shared_buffers=1GB", "-c", "max_wal_size=8GB"}
	case "capacity-4c8g-v2":
		// A diagnostic bundle inside the same 8 GiB container: a quarter of
		// it as shared buffers (taken from the operating system's file cache,
		// not added to it), checkpoints spaced further apart, and compressed
		// full-page images. fsync, synchronous_commit and full_page_writes
		// stay on. It tests the bundle; it does not show which setting helps.
		args = []string{"-c", "shared_buffers=2GB", "-c", "max_wal_size=16GB", "-c", "checkpoint_timeout=15min", "-c", "wal_compression=lz4"}
	}
	switch os.Getenv("SENTRY_PGTEST_SQL_STATEMENTS") {
	case "", "0":
	case "1":
		args = append(args, "-c", "shared_preload_libraries=pg_stat_statements", "-c", "pg_stat_statements.track_planning=on", "-c", "pg_stat_statements.track_utility=off")
	default:
		return nil, fmt.Errorf("SENTRY_PGTEST_SQL_STATEMENTS must be0or1")
	}
	return args, nil
}
