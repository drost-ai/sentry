package archive_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func nativeReviewEnable(t *testing.T, e *env, class string) {
	t.Helper()
	// This direct archiver fixture has no retention service. Preserve the
	// same durable orphan handoff that the platform's retention service owns.
	e.st.AddArchiveOrphanWork(func(tx *store.Tx, id string) error {
		return work.Enqueue(tx, "native-orphan-test", work.LaneBulk, id, e.now(), nil)
	})
	cfg := *e.st.GroupRetention()
	cfg.CustodyMode = store.SealedGroupCustodyV1
	cfg.ArchiveClass = class
	cfg.CustodyOverdueNanos = int64(e.ar.Config().OverdueAfter)
	cfg.ArchiveMaxRecords = 256
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestReviewNativeWorkerLeaseLossAfterVerifiedManifestCannotPublish(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	e.advance(31 * time.Second)
	old := e.lease("native-old-owner")
	var current work.Lease
	stolen := false
	e.ar.Faults = &archive.Faults{BeforeCommit: func() error {
		var err error
		current, err = work.Takeover(e.st, archive.LeaseName, "native-new-owner", time.Hour)
		stolen = err == nil
		return err
	}}
	var failed error
	for range 3 {
		failed = e.ar.Step(ctx, old)
		if failed != nil {
			break
		}
	}
	if !stolen || !errors.Is(failed, work.ErrLeaseLost) {
		t.Fatal("actual manifest publication did not reach/obey current lease", stolen, failed)
	}
	segment := ""
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c == nil || c.State != contract.ArchivePending || c.CommittedAt != nil || len(c.History) != 1 {
				t.Fatal("lost owner committed effective native custody", c)
			}
			segment = c.SegmentID
		}
		if segment == "" {
			t.Fatal("claim/work did not persist before upload")
		}
		seg, err := archive.GetSegment(tx, segment)
		if err != nil {
			return err
		}
		if seg == nil || seg.State != archive.StateUploaded || seg.MemberIndex != 2 {
			t.Fatal("failed publication changed durable segment", seg)
		}
		item, err := work.Get(tx, archive.QueueSegments, segment)
		if err != nil {
			return err
		}
		if item == nil {
			t.Fatal("lost lease completed durable segment work")
		}
		return tx.ForEach("journal", "", "", func(_ string, raw []byte) error {
			var event contract.Event
			if err := json.Unmarshal(raw, &event); err != nil {
				return err
			}
			if event.Type == contract.EventSensorCustodyBatch {
				t.Fatal("lost lease emitted native commit frames")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	before, err := e.reader.Head(ctx, e.segment(segment).ManifestKey, "")
	if err != nil {
		t.Fatal(err)
	}
	e.ar.Faults = nil
	if err := e.ar.Step(ctx, current); err != nil {
		t.Fatal("new lease did not finish exact durable work", err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c == nil || c.State != contract.ArchiveCommitted || c.Revision() != 2 {
				t.Fatal("new owner did not commit exactly once", c)
			}
		}
		seg, err := archive.GetSegment(tx, segment)
		if err != nil {
			return err
		}
		if seg.ManifestVer != before.VersionID {
			t.Fatal("lease retry changed verified exact manifest version")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewNativeQueuesAndSegmentWorkSurviveOrdinaryRestart(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	want := map[string][]byte{}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			raw, err := tx.RecordEnvelope(id)
			if err != nil {
				return err
			}
			want[id] = bytes.Clone(raw)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(31 * time.Second)
	for range 2 {
		if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	queued, err := e.st.NativeCustodyQueueGroups(ctx, true, 64)
	if err != nil || len(queued) != 1 {
		t.Fatal("missing durable membership-seal work", queued, err)
	}
	e.reopen()
	queued, err = e.st.NativeCustodyQueueGroups(ctx, true, 64)
	if err != nil || len(queued) != 1 {
		t.Fatal("ordinary restart lost seal queue", queued, err)
	}
	pause := errors.New("controlled stop after native build before upload")
	e.ar.Faults = &archive.Faults{AfterSeal: func() error { return pause }}
	lease := e.lease("native-before-restart")
	if err := e.ar.Step(ctx, lease); !errors.Is(err, pause) {
		t.Fatal("did not reach durable sealed segment/work", err)
	}
	segment := e.custody(ids[0]).SegmentID
	if segment == "" || e.segment(segment).State != archive.StateSealed {
		t.Fatal("paused native claim has no sealed segment")
	}
	e.reopen()
	if err := e.ar.Step(ctx, e.lease("native-after-restart")); err != nil {
		t.Fatal("restart failed to resume native segment", err)
	}
	cold := archive.NewCold(e.st, e.reader, e.kp)
	defer cold.Purge()
	for _, id := range ids {
		c := e.custody(id)
		if c == nil || c.State != contract.ArchiveCommitted || c.SegmentID != segment || c.Revision() != 2 {
			t.Fatal("ordinary restart changed native ownership/history", c)
		}
		raw, err := cold.Envelope(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, want[id]) {
			t.Fatal("restart changed actual cold bytes")
		}
	}
}
func nativeReviewAdmit(t *testing.T, e *env, target string, producer, start, count int) []string {
	t.Helper()
	sample := mixedCostSensor(target, producer, start, e.now())
	b := store.ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: target, Producer: sample.Identity.Producer}
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.PutSensorSource(contract.SensorSource{Format: contract.FormatSensorSource, Target: b.Target, Producer: b.Producer, Cluster: sample.Scope.Cluster, NodeUID: sample.Scope.NodeUID, Kinds: mixedCostKinds, Planes: []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow, contract.PlaneLog}, CreatedAt: e.now()})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.RegisterEpoch(b, sample.Identity.Epoch); err != nil {
		t.Fatal(err)
	}
	var records []*contract.SensorRecord
	var ids []string
	for seq := start; seq < start+count; seq++ {
		r := mixedCostSensor(target, producer, seq, e.now())
		records = append(records, r)
		ids = append(ids, r.Identity.EvidenceID())
	}
	out, err := e.st.CommitSensorRecords(b, records, []store.SensorHook{e.ar.ExtendSensor})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range out {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	return ids
}

func TestReviewNativeWorkerDoesNotSilentlySkipOverdueHistory(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	e.advance(e.ar.Config().OverdueAfter + 31*time.Second)
	lease := e.lease("native-overdue-review")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			return
		} /* explicit failclosed is safe until overdue support exists */
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return nil
			}
			if c == nil {
				t.Fatal("custody vanished")
			}
			if c.State == contract.ArchiveCommitted {
				seen := false
				for _, h := range c.History {
					seen = seen || h.State == contract.ArchiveOverdue
				}
				if !seen {
					t.Fatalf("late native worker committed after frozen overdue deadline with queued->committed only: revisions=%+v", c.History)
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewNativeWorkerKeepsTargetsClassesManifestAndLegacySeparate(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	type scope struct{ target, class string }
	want := map[string]scope{}
	add := func(ids []string, target, class string) {
		for _, id := range ids {
			want[id] = scope{target, class}
		}
	}
	add(nativeReviewAdmit(t, e, "demo-web", 0, 1, 4), "demo-web", e.ar.Config().Class)
	add(nativeReviewAdmit(t, e, "other-web", 1, 1, 4), "other-web", e.ar.Config().Class)
	legacy := e.commit("/native-legacy-review", []byte("ordinary HTTP body"))
	// A supported new-admission class change must leave old group identities
	// unchanged and keep their objects separate from the new class.
	e.cfg.Class = "cold"
	nativeReviewEnable(t, e, "cold")
	ar, err := archive.New(e.st, e.cfg, e.writer, e.reader, e.kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.ar = ar
	add(nativeReviewAdmit(t, e, "demo-web", 0, 5, 4), "demo-web", "cold")
	e.advance(31 * time.Second)
	lease := e.lease("native-scope-review")
	for range 6 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	segments := map[string]*archive.Segment{}
	if err := e.st.View(func(tx *store.Tx) error {
		for id, scope := range want {
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c == nil || c.State != contract.ArchiveCommitted || c.Target != scope.target || c.Class != scope.class {
				t.Fatal("effective native scope/custody changed", id, c, scope)
			}
			seg, err := archive.GetSegment(tx, c.SegmentID)
			if err != nil {
				return err
			}
			if seg == nil || seg.MemberIndex != 2 || seg.Target != scope.target || seg.Class != scope.class {
				t.Fatal("cross-target/class segment", seg, scope)
			}
			if err := archive.ValidateMemberIndex(tx, seg); err != nil {
				return err
			}
			for _, member := range seg.Entries {
				if want[member] != scope {
					t.Fatal("segment packed a foreign member", member, scope)
				}
			}
			segments[seg.ID] = seg
			if tx.GetRaw("custody", id) != nil {
				t.Fatal("native row materialized ordinary custody")
			}
		}
		c, err := archive.GetCustody(tx, legacy)
		if err != nil {
			return err
		}
		if c == nil || c.State != contract.ArchiveCommitted {
			t.Fatal("legacy HTTP no longer archives", c)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(segments) != 3 {
		t.Fatal("expected distinct target/class segment scopes", len(segments))
	}
	cold := archive.NewCold(e.st, e.reader, e.kp)
	defer cold.Purge()
	for id := range want {
		got, err := cold.Envelope(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		var local []byte
		if err := e.st.View(func(tx *store.Tx) error { var err error; local, err = tx.RecordEnvelope(id); return err }); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, local) {
			t.Fatal("native cold envelope changed", id)
		}
	}
	for _, seg := range segments {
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
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if m.Format != "drost.sentry.archive-manifest.v2" || m.Target != seg.Target || m.Class != seg.Class || len(m.NativeClaims) == 0 {
			t.Fatal("manifest lost exact native scope/ref", m)
		}
		for _, ref := range m.NativeClaims {
			if ref.Root == "" || ref.ClaimMAC == "" || ref.History == "" {
				t.Fatal("unbound native manifest ref", ref)
			}
		}
	}
}

func TestReviewNativeWorkerCorruptPayloadOrForeignManifestCannotCommit(t *testing.T) {
	for _, kind := range []string{"payload-authentication", "foreign-manifest"} {
		t.Run(kind, func(t *testing.T) {
			var traces []archive.SegmentTrace
			e := mixedCostEnv(t, &traces)
			nativeReviewEnable(t, e, e.ar.Config().Class)
			ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
			e.advance(31 * time.Second)
			lease := e.lease("native-corruption-review")
			conflictingSegment := ""
			if kind == "payload-authentication" {
				if err := e.st.Update(func(tx *store.Tx) error {
					raw := bytes.Clone(tx.GetRaw("record_envelopes", ids[0]))
					if len(raw) < 16 {
						t.Fatal("fixture has no encrypted split envelope")
					}
					raw[len(raw)-1] ^= 1
					return tx.PutRaw("record_envelopes", ids[0], raw)
				}); err != nil {
					t.Fatal(err)
				}
				for range 3 {
					_ = e.ar.Step(ctx, lease)
				}
			} else {
				pause := errors.New("stop before native upload")
				e.ar.Faults = &archive.Faults{AfterSeal: func() error { return pause }}
				var stopped error
				for range 3 {
					stopped = e.ar.Step(ctx, lease)
					if stopped != nil {
						break
					}
				}
				if !errors.Is(stopped, pause) {
					t.Fatal("did not produce an actual sealed native object", stopped)
				}
				seg := e.segment(e.custody(ids[0]).SegmentID)
				conflictingSegment = seg.ID
				foreign := []byte("{\"foreign\":true}")
				if _, err := e.writer.PutIfAbsent(ctx, seg.ManifestKey, bytes.NewReader(foreign), int64(len(foreign)), objstore.Checksum(foreign)); err != nil {
					t.Fatal(err)
				}
				e.ar.Faults = nil
				for range 3 {
					_ = e.ar.Step(ctx, lease)
				}
			}
			if err := e.st.View(func(tx *store.Tx) error {
				for _, id := range ids {
					c, err := archive.GetCustody(tx, id)
					if err != nil {
						return err
					}
					if c == nil {
						t.Fatal("custody vanished", kind)
					}
					if kind == "payload-authentication" && id == ids[0] {
						if c.State != contract.ArchiveLost || c.CommittedAt != nil || c.History[len(c.History)-1].Transition != contract.CustodyLost {
							t.Fatal("unverified payload was not explicitly quarantined", c)
						}
					}
					if kind == "foreign-manifest" && c.SegmentID == conflictingSegment && c.State == contract.ArchiveCommitted {
						t.Fatal("foreign manifest received custody credit", c)
					}
					if kind == "payload-authentication" && id == ids[0] {
						if tx.GetRaw("custody", id) == nil {
							t.Fatal("lost exception has no explicit custody")
						}
						continue
					}
					seg, err := archive.GetSegment(tx, c.SegmentID)
					if err != nil {
						return err
					}
					if seg == nil || len(seg.Skipped) != 0 {
						t.Fatal("member set silently changed", kind, seg)
					}
					if c.State == contract.ArchiveCommitted && seg.State != archive.StateCommitted {
						t.Fatal("custody has no verified committed segment")
					}
					if err := archive.ValidateMemberIndex(tx, seg); err != nil {
						return err
					}
					ordinary := tx.GetRaw("custody", id) != nil
					if ordinary != (kind == "payload-authentication" && id == ids[0]) {
						t.Fatal("ordinary state not limited to quarantined exception", kind, id)
					}
				}
				return tx.ForEach("journal", "", "", func(_ string, raw []byte) error {
					var event contract.Event
					if err := json.Unmarshal(raw, &event); err != nil {
						return err
					}
					if event.Type == contract.EventSensorCustodyBatch {
						if kind == "payload-authentication" {
							var frame contract.SensorCustodyBatchData
							if err := json.Unmarshal(event.Data, &frame); err != nil {
								return err
							}
							for _, change := range frame.Changes {
								if change.EvidenceID == ids[0] && change.State == contract.ArchiveCommitted {
									t.Fatal("corrupt member emitted committed frame")
								}
							}
						}
						var frame contract.SensorCustodyBatchData
						if err := json.Unmarshal(event.Data, &frame); err != nil {
							return err
						}
						for _, change := range frame.Changes {
							if change.State == contract.ArchiveCommitted && change.SegmentID == conflictingSegment {
								t.Fatal("foreign manifest emitted commitment")
							}
						}
					}
					return nil
				})
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
