package pgtest

import (
	"fmt"
	"os"

	"github.com/drost-ai/sentry/internal/pgprofile"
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
	if profile == "" {
		return pgprofile.Default, nil
	}
	if !pgprofile.Known(profile) {
		return "", fmt.Errorf("unknown diagnostic resource profile %q", profile)
	}
	return profile, nil
}
func resourceSettings() ([]string, error) {
	profile, err := ResourceProfile()
	if err != nil {
		return nil, err
	}
	// The definitions are shared with the Compose deployment
	// (internal/pgprofile): what is qualified is what is deployed.
	args, err := pgprofile.Args(profile)
	if err != nil {
		return nil, err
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
