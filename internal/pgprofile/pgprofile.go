// Package pgprofile declares the PostgreSQL resource profiles Sentry is
// qualified on. The test harness (internal/pgtest) and the Compose
// deployment (internal/localctl) read the same definitions, so a deployment
// that names a profile runs exactly the settings that were qualified.
//
// A profile only sizes memory, WAL and checkpoints. Durability and isolation
// are never part of a profile: fsync, full_page_writes and synchronous_commit
// stay on, WAL stays at replica level, and the catalog refuses a server
// running otherwise.
package pgprofile

import (
	"fmt"
	"slices"
)

const (
	// Default leaves the server's own settings unchanged.
	Default = "default"
	// CapacityV1 is the first profile for a 4 vCPU / 8 GiB host running
	// Sentry and its PostgreSQL together: 1 GiB of shared buffers.
	CapacityV1 = "capacity-4c8g-v1"
	// CapacityV2 is the profile the release is qualified on for that host
	// (owner decision 2026-11-14): a quarter of the memory as shared
	// buffers (taken from the operating system's file cache, not added to
	// it), checkpoints spaced further apart, and compressed full-page
	// images.
	CapacityV2 = "capacity-4c8g-v2"
)

// MaterializedBackupV1 is an optional backup-source policy for a
// dedicated Compose PostgreSQL role. It does not change a resource profile.
const (
	MaterializedBackupV1                 = "materialized-flat-v1"
	MaterializedBackupMaxTempKiB         = 3 << 20
	MaterializedBackupMaxTempBytes       = MaterializedBackupMaxTempKiB << 10
	MaterializedBackupMaxParallelWorkers = 2
	MaterializedBackupTempReserveBytes   = (1 + MaterializedBackupMaxParallelWorkers) * MaterializedBackupMaxTempBytes
)

// Names lists the profiles, in order of introduction.
var Names = []string{Default, CapacityV1, CapacityV2}

// Settings returns a profile's server settings as name=value pairs, in a
// fixed order. Default has none.
func Settings(name string) ([]string, error) {
	switch name {
	case "", Default:
		return nil, nil
	case CapacityV1:
		return []string{"shared_buffers=1GB", "max_wal_size=8GB"}, nil
	case CapacityV2:
		return []string{"shared_buffers=2GB", "max_wal_size=16GB", "checkpoint_timeout=15min", "wal_compression=lz4"}, nil
	}
	return nil, fmt.Errorf("unknown PostgreSQL resource profile %q (known: %v)", name, Names)
}

// Args returns a profile's settings as postgres command-line arguments.
func Args(name string) ([]string, error) {
	settings, err := Settings(name)
	if err != nil {
		return nil, err
	}
	var args []string
	for _, s := range settings {
		args = append(args, "-c", s)
	}
	return args, nil
}

// Known reports whether name is a declared profile.
func Known(name string) bool { return name == "" || slices.Contains(Names, name) }
