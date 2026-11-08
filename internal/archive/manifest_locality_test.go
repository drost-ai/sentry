package archive_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// Measure discovery, not just cache hits: known manifest members must not
// inspect unrelated groups. The disabled preference is the exhaustive control.
func TestManifestDiscoveryUsesPositivePlacementsAsGroupsGrow(t *testing.T) {
	for _, unrelated := range []int{8, 64, 128} {
		for _, hints := range []bool{false, true} {
			t.Run(fmt.Sprintf("groups%d/hints%t", unrelated, hints), func(t *testing.T) {
				e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Second, SegmentMaxRecords: 64, IndexedWork: true})
				if err := e.st.ConfigureEvidenceGroups(store.GroupRetention{JournalSeconds: 600, HistorySeconds: 600, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, Slots: 512, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 1024, MaxProtectedBytes: 128 << 20}); err != nil {
					t.Fatal(err)
				}
				if err := e.st.EnableGroupKeyRouting(); err != nil {
					t.Fatal(err)
				}
				if hints {
					e.ar.EnablePlacementHintsExperiment()
				}
				ids := sensorArchiveRecords(t, e, 32)
				// These unrelated native groups intentionally have no exclusion
				// certificates: an exhaustive lookup must examine them. Their
				// synthetic keys are never members of the archived segment.
				if err := e.st.Update(func(tx *store.Tx) error {
					for i := 0; i < unrelated; i++ {
						group := fmt.Sprintf("manifest_decoy_%03d", i)
						if err := tx.CreateCatalogGroup(group); err != nil {
							return err
						}
						end, err := tx.RouteGroup(group, "records")
						if err != nil {
							return err
						}
						id := (contract.EvidenceIdentity{Installation: inst, Target: "unrelated", Producer: "other", Epoch: "manifestfixture0001", Sequence: uint64(i + 1)}).EvidenceID()
						err = tx.PutRaw("records", id, []byte(`{}`))
						end()
						if err != nil {
							return err
						}
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				var before, discovered uint64
				var boundaries int
				e.ar.Faults = &archive.Faults{
					AfterUpload: func() error { before = e.st.GroupKeyRoutingStatistics().Considered; return nil },
					BeforeCommit: func() error {
						discovered += e.st.GroupKeyRoutingStatistics().Considered - before
						boundaries++
						return nil
					},
				}
				e.advance(2 * time.Second)
				began := time.Now()
				if err := e.step(e.lease("manifest-locality")); err != nil {
					t.Fatal(err)
				}
				t.Logf("unrelated=%d hints=%t manifest discovery groups=%d whole step=%s", unrelated, hints, discovered, time.Since(began))
				if boundaries != 1 || hints && discovered != 0 || !hints && discovered < uint64(unrelated) {
					t.Fatalf("manifest did not distinguish scoped discovery from exhaustive fallback: boundaries=%d groups=%d", boundaries, discovered)
				}
				seg := e.segment(e.custody(ids[0]).SegmentID)
				body, err := e.reader.GetRange(ctx, seg.ManifestKey, seg.ManifestVer, 0, 1<<20)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := io.ReadAll(body)
				body.Close()
				if err != nil {
					t.Fatal(err)
				}
				var m archive.Manifest
				if err := json.Unmarshal(raw, &m); err != nil || len(m.Records) != len(ids) || m.VersionID != seg.VersionID {
					t.Fatalf("invalid committed manifest: %v", err)
				}
				seen := map[string]bool{}
				if err := e.st.View(func(tx *store.Tx) error {
					for _, member := range m.Records {
						identity, _, _, err := tx.RecordIdentity(member.EvidenceID)
						if err != nil {
							return err
						}
						mac, found, err := tx.RecordDigestMAC(member.EvidenceID)
						if err != nil {
							return err
						}
						if !found || member.Identity != identity || member.DigestMAC != mac || seen[member.EvidenceID] {
							return fmt.Errorf("manifest identity, MAC or uniqueness mismatch: %s", member.EvidenceID)
						}
						seen[member.EvidenceID] = true
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				for _, id := range ids {
					if !seen[id] {
						t.Fatalf("manifest omitted %s", id)
					}
				}
			})
		}
	}
}

func TestManifestRestartFallbackKeepsPublishedBytes(t *testing.T) {
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Second, IndexedWork: true})
	cfg := store.GroupRetention{JournalSeconds: 600, HistorySeconds: 600, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 1024, MaxProtectedBytes: 128 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	e.ar.EnablePlacementHintsExperiment()
	ids := sensorArchiveRecords(t, e, 32)
	var published bool
	e.ar.Faults = &archive.Faults{AfterManifest: func() error {
		published = true
		return errors.New("interrupted after manifest publication")
	}}
	e.advance(2 * time.Second)
	_ = e.step(e.lease("manifest-before-restart"))
	if !published {
		t.Fatal("did not reach manifest publication")
	}
	before := e.segment(e.custody(ids[0]).SegmentID)
	version, err := e.reader.Head(ctx, before.ManifestKey, "")
	if err != nil {
		t.Fatal(err)
	}
	read := func() []byte {
		r, err := e.reader.GetRange(ctx, before.ManifestKey, version.VersionID, 0, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		raw, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	original := read()
	e.reopen()
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	e.ar.EnablePlacementHintsExperiment()
	e.advance(2 * time.Minute)
	if err := e.step(e.lease("manifest-after-restart")); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		c := e.custody(id)
		if c.State != contract.ArchiveCommitted || c.SegmentID != before.ID {
			t.Fatalf("cache loss changed commitment: %+v", c)
		}
	}
	after := e.segment(before.ID)
	if after.ManifestVer != version.VersionID || !bytes.Equal(original, read()) {
		t.Fatal("restart fallback changed the already published manifest or its exact version")
	}
}
