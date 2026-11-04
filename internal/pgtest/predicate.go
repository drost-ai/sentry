package pgtest

import (
	"fmt"
	"os"
)

// predicateProfile is optionally linked into a diagnostic test binary.
// This package is test infrastructure, never part of the shipped platform.
// Server defaults and all durability/isolation settings otherwise stay put.
var predicateProfile string

func predicateSettings() ([]string, error) {
	profile := os.Getenv("SENTRY_PGTEST_PREDICATE_PROFILE")
	if predicateProfile != "" {
		if profile != "" && profile != predicateProfile {
			return nil, fmt.Errorf("predicate profile differs from linked diagnostic profile")
		}
		profile = predicateProfile
	}
	switch profile {
	case "", "default":
		return nil, nil
	case "expanded":
		return []string{"-c", "max_pred_locks_per_transaction=1024", "-c", "max_pred_locks_per_relation=512", "-c", "max_pred_locks_per_page=16"}, nil
	default:
		return nil, fmt.Errorf("unknown diagnostic predicate profile %q", profile)
	}
}
