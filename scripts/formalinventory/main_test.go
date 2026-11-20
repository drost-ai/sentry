package main

import "testing"

func TestUpdateClassificationsKeepTheirExactBoundaries(t *testing.T) {
	cases := []struct {
		path, function, domain, lane string
	}{
		{"internal/store/group_custody_import.go", "*Store.RebindImportedNativeCustody", "exclusive_native_custody_import", "exclusive_startup_or_offline"},
		{"internal/store/group_custody_seal.go", "*Store.SealGroupCustody", "native_custody_seal_publication", "retention"},
		{"internal/store/group_custody_seal_batch.go", "*Store.SealGroupsCustody", "native_custody_seal_publication", "retention"},
		{"internal/store/group_key_filter.go", "*Store.PublishGroupKeyFilter", "native_identity_filter_publication", "retention"},
		{"internal/store/journal_range.go", "*Store.PublishJournalRange", "journal_range_index_publication", "retention"},
		{"internal/platform/sizing/store.go", "openStore", "separate_observation_store", "outside_platform_catalog"},
		{"internal/platform/sizing/store.go", "*store.collectSource", "separate_observation_store", "outside_platform_catalog"},
	}
	for _, tc := range cases {
		t.Run(tc.function, func(t *testing.T) {
			domain, lane := classify(tc.path, "Update", tc.function)
			if domain != tc.domain || lane != tc.lane {
				t.Fatalf("classification = %s/%s, want %s/%s", domain, lane, tc.domain, tc.lane)
			}
			// A future function or method in one of these files still needs
			// review; a familiar file name cannot silently classify it.
			for _, unknown := range []struct{ path, method, function string }{
				{tc.path, "Update", "*Store.UnreviewedWrite"},
				{tc.path, "UpdateCost", tc.function},
				{"internal/store/future_publication.go", "Update", tc.function},
			} {
				domain, lane := classify(unknown.path, unknown.method, unknown.function)
				if domain != "UNCLASSIFIED" || lane != "UNCLASSIFIED" {
					t.Fatalf("unreviewed reference classified as %s/%s: %+v", domain, lane, unknown)
				}
			}
		})
	}
}

func TestPhysicalDropIsRuntimeRetentionAfterWrapperRefactoring(t *testing.T) {
	for _, function := range []string{"*Store.PhysicalGroupDrop", "*Store.physicalGroupDrop"} {
		domain, lane := classify("internal/store/group_catalog.go", "Update", function)
		if domain != "native_group_physical_dispatch" || lane != "retention" {
			t.Fatalf("runtime physical deletion mislabeled as exclusive startup work: %s/%s", domain, lane)
		}
	}
}
