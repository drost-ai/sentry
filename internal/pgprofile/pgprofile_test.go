package pgprofile

import (
	"reflect"
	"strings"
	"testing"
)

// The qualified settings are part of the release evidence: changing one is a
// new profile, never an edit of an existing one.
func TestProfilesAreFrozen(t *testing.T) {
	for name, want := range map[string][]string{
		Default:    nil,
		CapacityV1: {"shared_buffers=1GB", "max_wal_size=8GB"},
		CapacityV2: {"shared_buffers=2GB", "max_wal_size=16GB", "checkpoint_timeout=15min", "wal_compression=lz4"},
	} {
		got, err := Settings(name)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: %v %v", name, got, err)
		}
	}
	if _, err := Settings("capacity-arbitrary"); err == nil || Known("capacity-arbitrary") {
		t.Fatal("an unknown profile was accepted")
	}
}

// No profile touches durability or isolation.
func TestProfilesNeverChangeDurability(t *testing.T) {
	for _, name := range Names {
		settings, _ := Settings(name)
		for _, s := range settings {
			for _, forbidden := range []string{"fsync", "full_page_writes", "synchronous_commit", "wal_level", "default_transaction_isolation"} {
				if strings.HasPrefix(s, forbidden+"=") {
					t.Fatalf("%s sets %s", name, s)
				}
			}
		}
	}
	args, _ := Args(CapacityV2)
	if len(args) != 8 || args[0] != "-c" || args[1] != "shared_buffers=2GB" {
		t.Fatalf("args %v", args)
	}
}
