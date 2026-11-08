package store

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestReviewCompleteCustodyFrameGuardsAndAtomicByteAccounting(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Date(2026, 11, 8, 20, 0, 0, 0, time.UTC)
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := 1; i <= 16; i++ {
		ids = append(ids, commitSensor(t, s, uint64(i)))
	}
	var group string
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err == nil {
			group = g.ID
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	base := make([]contract.CustodyEventData, 16)
	for i, id := range ids {
		base[i] = contract.CustodyEventData{EvidenceID: id, CustodyRevision: contract.CustodyRevision{Revision: 2, State: contract.ArchiveCommitted, Transition: contract.CustodyCommitted, At: now, SegmentID: contract.NewID("sg")}}
		if i > 0 {
			base[i].SegmentID = base[0].SegmentID
		}
	}
	snapshot := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		if err := s.View(func(tx *Tx) error {
			for _, b := range []string{bucketJournal, journalGroups, evidenceGroups, bucketMeta} {
				if err := tx.scan(b, catalog.ScanOptions{}, func(k string, v []byte) error { out[b+"/"+k] = string(bytes.Clone(v)); return nil }); err != nil {
					return err
				}
			}
			out["#head"] = string(seqKey(tx.Sequence(bucketJournal)))
			out["#bytes"] = string(seqKey(tx.Sequence(journalBytesCounter)))
			out["#groups"] = string(seqKey(tx.Sequence(journalGroups)))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := snapshot()
	for _, scenario := range []string{"empty", "seventeen", "duplicate_late", "revision_zero_late", "reason_late", "time_late", "segment_late", "missing_late", "target", "group", "retired_raw", "retired_derived", "byte_overflow"} {
		t.Run(scenario, func(t *testing.T) {
			changes := append([]contract.CustodyEventData(nil), base...)
			target, gid := layoutSensor.Target, group
			err := s.Update(func(tx *Tx) error {
				switch scenario {
				case "empty":
					changes = nil
				case "seventeen":
					changes = append(changes, base[0])
				case "duplicate_late":
					changes[15].EvidenceID = changes[0].EvidenceID
				case "revision_zero_late":
					changes[15].Revision = 0
				case "reason_late":
					changes[15].Reason = "forbidden"
				case "time_late":
					changes[15].At = now.Add(time.Nanosecond)
				case "segment_late":
					changes[15].SegmentID = contract.NewID("sg")
				case "missing_late":
					changes[15].EvidenceID = layoutSensorRecord(999).Identity.EvidenceID()
				case "target":
					target = "other"
				case "group":
					gid = group + "_wrong"
				case "retired_raw", "retired_derived":
					g, err := tx.EvidenceGroup(group)
					if err != nil {
						return err
					}
					if scenario == "retired_raw" {
						g.RawRetiredAt = &now
					} else {
						g.DerivedRetiredAt = &now
					}
					if err := tx.Put(evidenceGroups, group, g); err != nil {
						return err
					}
				case "byte_overflow":
					if err := tx.setCounter(journalBytesCounter, math.MaxUint64-10); err != nil {
						return err
					}
				}
				return tx.AppendCompleteCustodyFrame(target, gid, changes)
			})
			if scenario == "byte_overflow" {
				if err == nil || !strings.Contains(err.Error(), "overflow") {
					t.Fatal("missing byte overflow", err)
				}
			} else if !errors.Is(err, ErrIntegrity) {
				t.Fatal("missing integrity guard", scenario, err)
			}
			if !reflect.DeepEqual(before, snapshot()) {
				t.Fatal("failed complete-frame append changed durable state", scenario)
			}
		})
	}
	if err := s.Update(func(tx *Tx) error {
		h, _ := tx.Head()
		oldBytes := tx.Sequence(journalBytesCounter)
		if err := tx.AppendCompleteCustodyFrame(layoutSensor.Target, group, base); err != nil {
			return err
		}
		if tx.Sequence(bucketJournal) != h+1 {
			t.Fatal("full frame allocated more than one event")
		}
		raw := tx.GetRaw(bucketJournal, seqKey(h+1))
		if tx.Sequence(journalBytesCounter)-oldBytes != uint64(len(raw)) {
			t.Fatal("full payload not charged at append")
		}
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		if g.JournalThrough != h+1 {
			t.Fatal("missing group dependency")
		}
		return tx.ValidateJournalAccounting()
	}); err != nil {
		t.Fatal(err)
	}
	// Close the current journal group while capacity exists, then occupy all
	// remaining real backend slots. A new control frame must fail atomically;
	// an existing open control group may deliberately extend when slots are full.
	if err := s.Update(func(tx *Tx) error {
		if err := tx.sealJournalGroup(true); err != nil {
			return err
		}
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		states, err := native.Groups(true)
		if err != nil {
			return err
		}
		for i := len(states); i < testGroupRetention().Slots; i++ {
			if err := native.CreateGroup(fmt.Sprintf("review_reserved_%03d", i)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	full := snapshot()
	if err := s.Update(func(tx *Tx) error { return tx.AppendCompleteCustodyFrame(layoutSensor.Target, group, base) }); !errors.Is(err, catalog.ErrGroupCapacity) {
		t.Fatal("missing actual native capacity refusal", err)
	}
	if !reflect.DeepEqual(full, snapshot()) {
		t.Fatal("native capacity failure committed partial frame or accounting")
	}
}
