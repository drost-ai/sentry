package archive_test

import (
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/store"
)

func TestMemberIndexAuthenticatesMixedLegacySubset(t *testing.T) {
	for _, indexed := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy_scheduler", true: "indexed_scheduler"}[indexed], func(t *testing.T) {
			e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Second, IndexedWork: indexed})
			if err := e.st.ConfigureEvidenceGroups(store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}); err != nil {
				t.Fatal(err)
			}
			http := e.commit("/ordinary", []byte("ordinary legacy HTTP"))
			sensor := sensorArchiveRecords(t, e, 16)
			e.advance(2 * time.Second)
			if err := e.step(e.lease("classify")); err != nil {
				t.Fatal(err)
			}
			seg := e.segment(e.custody(http).SegmentID)
			if seg.MemberIndex != 1 || seg.NativeMembers != 16 || len(seg.LegacyMembers) != 1 || seg.LegacyMembers[0] != http || len(seg.Entries) != 17 {
				t.Fatal("incorrect physical member classification", seg)
			}
			if err := e.st.View(func(tx *store.Tx) error { return archive.ValidateMemberIndex(tx, seg) }); err != nil {
				t.Fatal(err)
			}
			bad := *seg
			bad.NativeMembers--
			bad.LegacyMembers = append(append([]string(nil), seg.LegacyMembers...), sensor[0])
			if err := e.st.View(func(tx *store.Tx) error { return archive.ValidateMemberIndex(tx, &bad) }); !errors.Is(err, store.ErrIntegrity) {
				t.Fatal("tampered classification accepted", err)
			}
			other := *seg
			other.ID = "sg_bbbbbbbbbbbbbbbbbbbbbbbbbb"
			if err := e.st.View(func(tx *store.Tx) error { return archive.ValidateMemberIndex(tx, &other) }); !errors.Is(err, store.ErrIntegrity) {
				t.Fatal("classification transplanted to another resource", err)
			}
		})
	}
}
