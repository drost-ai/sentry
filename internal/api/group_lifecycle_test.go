package api_test

import (
	"context"
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
	"net/url"
	"testing"
	"time"
)

// Functional journey with an explicitly advanced test clock. It is not a
// latency/capacity measurement. All mutations and evidence reads use the API;
// internal reads additionally assert physical collection and group scheduling.
func TestGroupedSensorPublicLifecycleAndRestart(t *testing.T) {
	cfg := &store.GroupRetention{BucketSeconds: 1, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 10, HistorySeconds: 10, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 128, MaxProtectedBytes: 16 << 20}
	f := newSensorFixtureWithOptions(t, testenv.Options{GroupRetention: cfg, Archive: "local", ArchiveTune: func(a *platform.ArchiveConfig) { a.ExperimentalIndexedWork = true; a.SegmentMaxAgeSeconds = 1 }})
	if f.env.Platform.Archive.Archiver.Config().SegmentMaxRecords != 256 {
		t.Fatal("group archive publication bound not applied")
	}
	ctx := context.Background()
	admin := f.env.AdminClient()
	var issued contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "group-custodian", Role: contract.RoleCustodian}, &issued); err != nil {
		t.Fatal(err)
	}
	grant := contract.GrantSpec{Principal: issued.Principal.PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapRetentionAdminister, contract.CapEvidenceHold}, Constraints: constraints()}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", grant, nil); err != nil {
		t.Fatal(err)
	}
	custodian := apiclient.New(f.env.PlatformURL(), issued.Token, nil)
	grant.Principal = f.env.Principals["defender"].PrincipalID
	grant.Capabilities = []string{contract.CapRawRead}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", grant, nil); err != nil {
		t.Fatal(err)
	}
	defender := f.env.Client("defender")
	var scope contract.RetentionScope
	if err := custodian.Do(ctx, "GET", "/v1/retention/scope?target="+url.QueryEscape(testenv.Target), nil, &scope); err != nil {
		t.Fatal(err)
	}
	spec := contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: testenv.Target, Enabled: true, RawSeconds: 60, DerivedSeconds: 60, Scope: scope}
	var plan contract.RetentionPlan
	if err := custodian.Do(ctx, "POST", "/v1/retention/plans", contract.RetentionPlanRequest{Policy: spec}, &plan); err != nil {
		t.Fatal(err)
	}
	if err := custodian.Do(ctx, "PUT", "/v1/retention/policies/"+testenv.Target, contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "group lifecycle journey"}, nil); err != nil {
		t.Fatal(err)
	}
	records := []contract.SensorRecord{f.exec("ordinary", []byte("ordinary")), f.exec("held", []byte("held"))}
	receipts := f.commit(records...)
	for _, r := range receipts.Results {
		if r.Status != contract.BatchCommitted {
			t.Fatal(r)
		}
	}
	ordinary, held := receipts.Results[0].EvidenceID, receipts.Results[1].EvidenceID
	var gid string
	if err := f.env.Store().View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ordinary)
		if err != nil {
			return err
		}
		if g == nil {
			return fmt.Errorf("sensor was not grouped")
		}
		gid = g.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var holds []contract.Hold
	for i := 0; i < 2; i++ {
		var h contract.Hold
		if err := custodian.Do(ctx, "POST", "/v1/holds", contract.HoldRequest{Target: testenv.Target, EvidenceIDs: []string{held}, Reason: "independent raw protection", IdempotencyKey: fmt.Sprintf("group-hold-%d", i)}, &h); err != nil {
			t.Fatal(err)
		}
		if len(h.Records) != 1 || h.Records[0].Outcome != "held" {
			t.Fatal(h)
		}
		holds = append(holds, h)
	}
	if err := custodian.Do(ctx, "POST", "/v1/holds/"+holds[0].HoldID+"/release", contract.ReleaseHoldRequest{Reason: "second owner remains"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.sensor.Do(ctx, "POST", "/v1/sensor-producer/settlements", contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: sensorEpoch, SettledThrough: 2, IdempotencyKey: "group-settlement", RestoreIncarnation: f.env.Store().Incarnation()}, nil); err != nil {
		t.Fatal(err)
	}
	f.advance(2 * time.Second)
	f.env.WaitFor("archive committed and membership anchored", 20*time.Second, func() bool {
		// Advance the explicit test clock so scheduled 100 ms transitions can run.
		f.advance(100 * time.Millisecond)
		var ready bool
		_ = f.env.Store().View(func(tx *store.Tx) error {
			g, err := tx.EvidenceGroup(gid)
			ready = err == nil && g != nil && g.SealedAt != nil && g.PendingCustody == 0
			return err
		})
		return ready
	})
	var events contract.EventPage
	if err := defender.Do(ctx, "GET", "/v1/events?target="+testenv.Target+"&types="+contract.EventSensorCustodyBatch, nil, &events); err != nil {
		t.Fatal(err)
	}
	if len(events.Events) == 0 {
		t.Fatal("versioned custody batch was not visible through the API")
	}
	var original *archive.Segment
	if err := f.env.Store().View(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, held)
		if err != nil {
			return err
		}
		original, err = archive.GetSegment(tx, c.SegmentID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.advance(65 * time.Second)
	f.env.WaitFor("raw and derived group physical collection", 20*time.Second, func() bool {
		// Advance the explicit test clock so scheduled 100 ms transitions can run.
		f.advance(100 * time.Millisecond)
		var ready bool
		_ = f.env.Store().View(func(tx *store.Tx) error {
			g, err := tx.EvidenceGroup(gid)
			ready = err == nil && g != nil && g.RawCollected && g.DerivedCollected
			return err
		})
		return ready
	})
	var isolated *archive.Segment
	if err := f.env.Store().View(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, held)
		if err != nil {
			return err
		}
		isolated, err = archive.GetSegment(tx, c.SegmentID)
		if c.SegmentID == original.ID || c.ReplacementSegment != "" || !c.Isolated || isolated == nil || len(isolated.Entries) != 1 || isolated.Entries[0] != held || isolated.VersionID != c.VersionID {
			t.Fatal("held copy was not independently committed", c)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.env.WaitFor("shared remote object released despite raw hold", 20*time.Second, func() bool {
		f.advance(100 * time.Millisecond)
		_, err := f.env.Platform.Archive.Reader.Head(ctx, original.ObjectKey, original.VersionID)
		return errors.Is(err, objstore.ErrNotFound)
	})
	// Force the next raw read through the replacement object, not local bytes.
	if err := f.env.Store().EvictLocal(held, func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, held)
		if err != nil {
			return err
		}
		if c == nil || c.SegmentID != isolated.ID || c.VersionID != isolated.VersionID {
			return store.ErrIntegrity
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var raw contract.SensorRawEvidence
	if err := defender.Do(ctx, "POST", "/v1/sensor/evidence/"+held+"/access", contract.RawAccessRequest{Reason: "remaining owner's copy"}, &raw); err != nil {
		t.Fatal("remaining owner lost raw evidence", err)
	}
	if err := defender.Do(ctx, "POST", "/v1/sensor/evidence/"+ordinary+"/access", contract.RawAccessRequest{Reason: "expired history"}, nil); apiCode(err) != contract.ErrNotFound {
		t.Fatal("retired ID mapping did not expire", err)
	}
	unknownIdentity := records[0].Identity
	unknownIdentity.Sequence = 999999
	var previous *apiclient.Error
	for _, id := range []string{ordinary, unknownIdentity.EvidenceID()} {
		err := defender.Do(ctx, "POST", "/v1/sensor/evidence/"+id+"/access", contract.RawAccessRequest{Reason: "retained-history contract"}, nil)
		detail, ok := err.(*apiclient.Error)
		if !ok || detail.Body.Code != contract.ErrNotFound || detail.Body.Message != "evidence not found within retained history available to this caller" {
			t.Fatalf("opaque lookup invented an expiry/existence fact: %v", err)
		}
		if previous != nil && previous.Body.Message != detail.Body.Message {
			t.Fatal("expired opaque identity distinguishable from unknown")
		}
		previous = detail
	}
	var page contract.SensorObservationPage
	if err := defender.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target}, &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Observations) != 1 || page.Observations[0].EvidenceID != held {
		t.Fatal("group/exception query merge", page)
	}
	f.env.StopPlatform()
	f.env.StartPlatform()
	// The producer client keeps the same stable public address and credential.
	defender = f.env.Client("defender")
	if err := defender.Do(ctx, "POST", "/v1/sensor/evidence/"+held+"/access", contract.RawAccessRequest{Reason: "after restart"}, nil); err != nil {
		t.Fatal(err)
	}
	again := f.commit(records...)
	if again.Results[0].Status != contract.BatchRejected || again.Results[0].Error.Code != contract.ErrReplayBelowFloor || again.Results[1].Status != contract.BatchDuplicate {
		t.Fatal("restore/replay fences or held identity changed", again)
	}
}
