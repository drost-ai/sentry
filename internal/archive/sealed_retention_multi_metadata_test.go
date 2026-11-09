package archive_test

import (
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// The first full-reference reproduction stopped retiring after its first group
// with two independent incident citations. Archive completion alone must not
// let protected metadata poison native membership or starve later groups.
func TestNativeRetirementCopiesTwoMetadataCitationsBeforeRawExpiry(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	e.advance(31 * time.Second)
	lease := e.lease("two-metadata-citations")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	var group string
	if err := e.st.Update(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		group = g.ID
		for i, id := range ids[:2] {
			owner := []string{"incident-one", "incident-two"}[i]
			if err := tx.ProtectGroupEvidence(id, "citation", owner, false); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(70 * time.Second)
	retired := false
	for attempt := 0; attempt < 5; attempt++ {
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			if err == nil && out.Raw == 3 {
				retired = true
			}
			return err
		}); err != nil {
			t.Fatalf("two protected metadata members prevented raw retirement: %v", err)
		}
		if retired {
			break
		}
	}
	if !retired {
		t.Fatal("bounded metadata preparation did not permit raw retirement")
	}
}

func metadataCitationFixture(t *testing.T) (*env, []string, string) {
	t.Helper()
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	e.advance(31 * time.Second)
	lease := e.lease("metadata-preparation-boundaries")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	var group string
	if err := e.st.Update(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		group = g.ID
		for i, id := range ids[:2] {
			if err := tx.ProtectGroupEvidence(id, "citation", []string{"one", "two"}[i], false); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(70 * time.Second)
	return e, ids, group
}
func TestNativeCitationPreparationRestartDoesNotDoubleCountExpiry(t *testing.T) {
	e, ids, group := metadataCitationFixture(t)
	rawTotal := 0
	retired := false
	for attempt := 0; attempt < 5; attempt++ {
		rawDelta := 0
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			rawDelta, _ = tx.Expired()
			retired = err == nil && out.Raw == 3
			return err
		}); err != nil {
			t.Fatal(err)
		}
		rawTotal += rawDelta // Only the committed attempt contributes.
		e.reopen()
		if retired {
			break
		}
	}
	if !retired || rawTotal != 3 {
		t.Fatal("preparation/restart lost progress or counted native and ordinary expiry twice", retired, rawTotal)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		raw, _ := tx.Expired()
		if raw != 0 || out.Raw != 0 {
			t.Fatal("repeat expiry counted again", raw, out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if err := e.st.View(func(tx *store.Tx) error { _, err := tx.RecordEnvelope(id); return err }); !errors.Is(err, store.ErrExpired) {
			t.Fatal("expired raw remains readable", id, err)
		}
	}
}
func TestNativeCitationPreparationHonorsExtendedPeriodAndLateRawOwner(t *testing.T) {
	e, ids, group := metadataCitationFixture(t)
	if err := e.st.Update(func(tx *store.Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		if err == nil && (out.Raw != 0 || out.Deferred != "protected_archive_copy") {
			t.Fatal(out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cfg := *e.st.GroupRetention()
	original := cfg
	cfg.RawSeconds = 120
	cfg.DerivedSeconds = 120
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		raw, _ := tx.Expired()
		if err == nil && (out.Raw != 0 || raw != 0 || out.Deferred != "raw_period") {
			t.Fatal("extended policy did not protect preparation", out, raw)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error { _, err := tx.RecordEnvelope(ids[1]); return err }); err != nil {
		t.Fatal("extension lost the not-yet-prepared raw member", err)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return tx.ProtectGroupEvidence(ids[1], "hold", "late-raw-owner", true) }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ConfigureEvidenceGroups(original); err != nil {
		t.Fatal(err)
	}
	retired := false
	isolatedBarrier := false
	lease := e.lease("metadata-preparation-boundaries")
	for range 5 {
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			retired = err == nil && out.Raw == 3
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if retired {
			break
		}
		c := e.custody(ids[1])
		if c != nil && c.ReplacementSegment != "" {
			isolatedBarrier = true
			if err := e.st.View(func(tx *store.Tx) error {
				g, err := tx.EvidenceGroup(group)
				if err == nil && g.RawRetiredAt != nil {
					t.Fatal("base retired before exact isolated copy proof")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := e.ar.Step(ctx, lease); err != nil {
				t.Fatal(err)
			}
			if c := e.custody(ids[1]); c == nil || !c.Isolated || c.ReplacementSegment != "" {
				t.Fatal("isolated replacement was not actually published", c)
			}
		}
	}
	if !isolatedBarrier {
		t.Fatal("late raw owner bypassed isolated-copy readiness")
	}

	if !retired {
		t.Fatal("late owner prevented bounded base retirement")
	}
	if err := e.st.View(func(tx *store.Tx) error { _, err := tx.RecordEnvelope(ids[1]); return err }); err != nil {
		t.Fatal("late independent raw owner lost its copy", err)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return tx.ReleaseGroupEvidence(ids[1], "citation", "two") }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error { _, err := tx.RecordEnvelope(ids[1]); return err }); err != nil {
		t.Fatal("releasing one owner removed another owner's raw protection", err)
	}
}

func TestNativeMetadataExpiryRollsBackIfAuthorizeExtendsCurrentPeriod(t *testing.T) {
	e, ids, group := metadataCitationFixture(t)
	// A period change during the atomic copy/expiry must roll back both.
	calls := 0
	err := e.st.Update(func(tx *store.Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(tx *store.Tx) error {
			calls++
			if calls == 2 {
				cfg := *e.st.GroupRetention()
				cfg.RawSeconds = 120
				cfg.DerivedSeconds = 120
				return tx.Put("evidence_group_config", "current", cfg)
			}
			return nil
		})
		return err
	})
	if !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("period extension during destructive preparation was accepted", calls, err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		var cfg store.GroupRetention
		if _, err := tx.Get("evidence_group_config", "current", &cfg); err != nil {
			return err
		}
		if cfg.RawSeconds != 60 {
			t.Fatal("failed transaction retained its callback policy mutation", cfg.RawSeconds)
		}
		for _, id := range ids {
			if _, err := tx.RecordEnvelope(id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal("rolled-back metadata expiry removed raw bytes", err)
	}
}

func TestNativeMetadataPreparationHonorsRawOwnerRegisteredByCopyHook(t *testing.T) {
	e, ids, group := metadataCitationFixture(t)
	target := ""
	e.st.AddGroupExceptionCopied(func(tx *store.Tx, id string) error {
		if target == "" {
			target = id
		}
		if id != target {
			return nil
		}
		return tx.ProtectGroupEvidence(id, "hold", "same-transaction-owner", true)
	})
	if err := e.st.Update(func(tx *store.Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if target == "" {
		t.Fatal("materialization hook was not exercised")
	}
	if err := e.st.View(func(tx *store.Tx) error {
		held, err := tx.GroupNeedsRaw(target)
		if err != nil {
			return err
		}
		if !held {
			t.Fatal("copy hook's successful owner was not committed")
		}
		_, err = tx.RecordEnvelope(target)
		return err
	}); err != nil {
		t.Fatal("a successful raw owner committed alongside expired evidence", err)
	}
	for _, id := range ids {
		if id == target {
			continue
		}
		if err := e.st.View(func(tx *store.Tx) error { _, err := tx.RecordEnvelope(id); return err }); err != nil {
			t.Fatal("preparing one exception destroyed another member", err)
		}
	}
}

func TestNativeRetirementRejectsCorruptDuplicateExceptionIdentity(t *testing.T) {
	e, ids, group := metadataCitationFixture(t)
	if err := e.st.Update(func(tx *store.Tx) error {
		for i, id := range ids[:2] {
			if err := tx.ProtectGroupEvidence(id, "hold", []string{"raw-owner-a", "raw-owner-b"}[i], true); err != nil {
				return err
			}
		}
		key := group + "\x00" + ids[0]
		var x store.GroupException
		if found, err := tx.Get("evidence_group_exceptions", key, &x); err != nil {
			return err
		} else if !found {
			t.Fatal("no real A exception")
		}
		// Keep B's valid row and both indices. Counts and duplicate snapshots alone
		// cannot distinguish the corrupt A->B row from two real protected members.
		x.EvidenceID = ids[1]
		return tx.Put("evidence_group_exceptions", key, x)
	}); err != nil {
		t.Fatal(err)
	}
	lease := e.lease("metadata-preparation-boundaries")
	retired := false
	for range 8 {
		err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			retired = err == nil && out.Raw > 0
			return err
		})
		if errors.Is(err, store.ErrIntegrity) {
			if err := e.st.View(func(tx *store.Tx) error { _, err := tx.GroupNeedsRaw(ids[0]); return err }); !errors.Is(err, store.ErrIntegrity) {
				t.Fatal("raw ownership lookup accepted corrupt identity", err)
			}
			if err := e.st.Update(func(tx *store.Tx) error { return tx.ReleaseGroupEvidence(ids[0], "hold", "raw-owner-a") }); !errors.Is(err, store.ErrIntegrity) {
				t.Fatal("owner release accepted corrupt identity", err)
			}
			if err := e.st.View(func(tx *store.Tx) error { _, err := tx.RecordEnvelope(ids[0]); return err }); err != nil {
				t.Fatal("refusal did not preserve protected A", err)
			}
			return
		}
		if err != nil {
			t.Fatal("unexpected refusal", err)
		}
		if retired {
			break
		}
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal("real protected B copy", err)
		}
	}
	if retired {
		err := e.st.View(func(tx *store.Tx) error { _, err := tx.RecordEnvelope(ids[0]); return err })
		t.Fatalf("corrupt duplicate B exception hid protected A during retirement: A read=%v", err)
	}
	t.Fatal("corrupt exception identity was not explicitly refused")
}

// A released owner is no longer an active exception, but its materialized
// ordinary copy is still outside native membership and expires independently.
func TestNativeDerivedExpiryDoesNotRecountReleasedMaterializedMembers(t *testing.T) {
	e, ids, group := metadataCitationFixture(t)
	cfg := *e.st.GroupRetention()
	cfg.DerivedSeconds = 120
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	retired := false
	for range 5 {
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			retired = err == nil && out.Raw == 3
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if retired {
			break
		}
	}
	if !retired {
		t.Fatal("raw base never retired")
	}
	if err := e.st.CollectEvidenceGroup(ctx, group, true, func(*store.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids[:2] {
		if err := e.st.Update(func(tx *store.Tx) error {
			return tx.ReleaseGroupEvidence(id, "citation", []string{"one", "two"}[i])
		}); err != nil {
			t.Fatal(err)
		}
	}
	b := store.ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: "demo-web", Producer: "sensor-0"}
	if _, err := e.st.Settle(b, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: "pipelineprobe0001", SettledThrough: 3, IdempotencyKey: "released-derived-count", RestoreIncarnation: e.st.Incarnation()}); err != nil {
		t.Fatal(err)
	}
	e.advance(130 * time.Second)
	groupDerived := 0
	if err := e.st.Update(func(tx *store.Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		_, groupDerived = tx.Expired()
		if err == nil && out.Derived != 3 {
			t.Fatal("base derived slot did not retire", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if groupDerived != 1 {
		t.Fatal("group expiry credited detached ordinary members", groupDerived)
	}
	ordinary := 0
	for _, id := range ids[:2] {
		if err := e.st.Update(func(tx *store.Tx) error {
			if err := tx.ExpireDerived(id, "independent ordinary expiry"); err != nil {
				return err
			}
			_, n := tx.Expired()
			ordinary += n
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if ordinary != 2 || groupDerived+ordinary != len(ids) {
		t.Fatal("derived expiry was not exactly once per record", groupDerived, ordinary)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		_, n := tx.Expired()
		if n != 0 {
			t.Fatal("repeat counted again", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeDerivedPreparationAfterRawOwnerReleaseKeepsMetadataAndProgresses(t *testing.T) {
	e, ids, group := metadataCitationFixture(t)
	cfg := *e.st.GroupRetention()
	cfg.DerivedSeconds = 120
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return tx.ProtectGroupEvidence(ids[0], "hold", "temporary-raw", true) }); err != nil {
		t.Fatal(err)
	}
	lease := e.lease("metadata-preparation-boundaries")
	retired := false
	for range 8 {
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			retired = err == nil && out.Raw == 3
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if retired {
			break
		}
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	if !retired {
		t.Fatal("raw base never retired")
	}
	if err := e.st.CollectEvidenceGroup(ctx, group, true, func(*store.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return tx.ReleaseGroupEvidence(ids[0], "hold", "temporary-raw") }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error { _, err := tx.RecordEnvelope(ids[0]); return err }); err != nil {
		t.Fatal("fixture lacks live detached raw copy", err)
	}
	b := store.ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: "demo-web", Producer: "sensor-0"}
	if _, err := e.st.Settle(b, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: "pipelineprobe0001", SettledThrough: 3, IdempotencyKey: "released-raw-derived-progress", RestoreIncarnation: e.st.Incarnation()}); err != nil {
		t.Fatal(err)
	}
	e.advance(130 * time.Second)
	// A current raw-policy extension during the preparation must roll back
	// the ordinary expiry, even though the base raw slot is already gone.
	calls := 0
	err := e.st.Update(func(tx *store.Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(tx *store.Tx) error {
			calls++
			if calls == 2 {
				latest := cfg
				latest.RawSeconds = 1000
				latest.DerivedSeconds = 1000
				return tx.Put("evidence_group_config", "current", latest)
			}
			return nil
		})
		return err
	})
	if !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("late raw extension did not roll back preparation", calls, err)
	}
	if err := e.st.View(func(tx *store.Tx) error { _, err := tx.RecordEnvelope(ids[0]); return err }); err != nil {
		t.Fatal("failed preparation lost retained raw copy", err)
	}
	derived := false
	for range 4 {
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			derived = err == nil && out.Derived == 3
			return err
		}); err != nil {
			t.Fatal("bounded preparation could not progress", err)
		}
		if derived {
			break
		}
	}
	if !derived {
		t.Fatal("ordinary metadata copy permanently pinned native derived group")
	}
	if err := e.st.View(func(tx *store.Tx) error { _, err := tx.RecordEnvelope(ids[0]); return err }); !errors.Is(err, store.ErrExpired) {
		t.Fatal("released raw retained past policy", err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		needed, err := tx.GroupNeedsMetadata(ids[0])
		if err == nil && !needed {
			t.Fatal("metadata owner was lost")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
