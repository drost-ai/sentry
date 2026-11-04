package store

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/drost-ai/sentry/internal/contract"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
)

type boundedTraceStep struct {
	Op              string `json:"op"`
	Source          string `json:"source"`
	RequestHistory  int    `json:"request_history"`
	Key             uint64 `json:"key"`
	Through         uint64 `json:"through"`
	Fingerprint     string `json:"fingerprint"`
	Result          string `json:"result"`
	ReceiptFloor    uint64 `json:"receipt_floor"`
	Floor           uint64 `json:"floor"`
	History         int    `json:"history"`
	LastKind        string `json:"last_kind"`
	LastKey         uint64 `json:"last_key"`
	LastFingerprint string `json:"last_fingerprint"`
}

func TestBoundedSettlementObservedTrace(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer func() { s.Close() }()
	s.RegisterEpoch(binding, replayEpoch)
	histories := map[string]int{"": 0}
	fingerprints := map[string]string{}
	fingerprint := func(req contract.ProducerSettlement) string {
		d := settlementDigest(req)
		if fingerprints[d] == "" {
			fingerprints[d] = fmt.Sprintf("f%d", len(fingerprints)+1)
		}
		return fingerprints[d]
	}
	var steps []boundedTraceStep
	emit := func(x boundedTraceStep) {
		x.History = histories[s.Incarnation()]
		x.LastKind = "none"
		x.LastFingerprint = "none"
		if err := s.View(func(tx *Tx) error {
			var ep epochEntry
			if _, err := tx.Get(bucketEpochs, epochKey(binding, replayEpoch), &ep); err != nil {
				return err
			}
			if r := ep.Replay; r != nil {
				x.Floor = r.Floor
				if r.Incarnation == s.Incarnation() {
					x.LastKind = "legacy"
					if r.LastFormat == contract.FormatProducerSettlementV2 {
						x.LastKind = "bounded"
						x.LastKey, _ = strconv.ParseUint(strings.TrimPrefix(r.LastKey, "ss2_"), 16, 64)
						x.LastFingerprint = fingerprints[r.LastDigest]
					}
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		steps = append(steps, x)
	}
	submit := func(req contract.ProducerSettlement, source, want string) {
		who := binding
		if source == "other" {
			who.Producer = "gw-other"
		}
		fp := fingerprint(req)
		r, err := s.Settle(who, req)
		result := "accepted"
		if err != nil {
			switch apiCode(err) {
			case "idempotency_conflict":
				result = "conflict"
			case "conflict/settlement_receipt_unavailable":
				result = "history_unavailable"
			default:
				result = "refused"
			}
		} else if r.Duplicate {
			result = "duplicate"
		}
		if result != want {
			t.Fatalf("result %s want %s: %v", result, want, err)
		}
		k, _ := strconv.ParseUint(strings.TrimPrefix(req.IdempotencyKey, "ss2_"), 16, 64)
		emit(boundedTraceStep{Op: "submit", Source: source, RequestHistory: histories[req.RestoreIncarnation], Key: k, Through: req.SettledThrough, Fingerprint: fp, Result: result, ReceiptFloor: r.ReplayFloor})
	}
	a := boundedSettlement(1, "", absentRun(1, 1, contract.AbsentLost))
	submit(a, "owner", "accepted")
	s.Close()
	s = e.open(t, nil)
	emit(boundedTraceStep{Op: "restart"})
	submit(a, "owner", "duplicate")
	changed := a
	changed.Absent = []contract.AbsentInterval{absentRun(1, 1, contract.AbsentRejected)}
	submit(changed, "owner", "conflict")
	b := boundedSettlement(2, "", absentRun(2, 2, contract.AbsentLost))
	submit(b, "owner", "accepted")
	submit(a, "owner", "history_unavailable")
	bad := boundedSettlement(3, "", absentRun(3, 3, contract.AbsentLost))
	bad.IdempotencyKey = contract.BoundedSettlementKey(1)
	submit(bad, "owner", "refused")
	submit(boundedSettlement(3, "", absentRun(3, 3, contract.AbsentLost)), "other", "refused")
	if _, err := s.Settle(binding, settlement(3, "legacy-trace", s.Incarnation(), absentRun(3, 3, contract.AbsentLost))); err != nil {
		t.Fatal(err)
	}
	emit(boundedTraceStep{Op: "legacy", Through: 3, Result: "legacy"})
	submit(b, "owner", "history_unavailable")
	// No intervening mutation: the restore boundary keeps this snapshot's floor.
	emit(boundedTraceStep{Op: "snapshot", Result: "snapshot"})
	id := "rs_bounded_trace"
	if err := s.Update(func(tx *Tx) error { _, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: id}); return err }); err != nil {
		t.Fatal(err)
	}
	histories[id] = 1
	emit(boundedTraceStep{Op: "restore", Result: "restored"})
	submit(b, "owner", "refused")
	submit(boundedSettlement(3, id), "owner", "history_unavailable")
	c := boundedSettlement(4, id, absentRun(4, 4, contract.AbsentLost))
	submit(c, "owner", "accepted")
	submit(c, "owner", "duplicate")
	s.Close()
	s = e.open(t, nil)
	emit(boundedTraceStep{Op: "restart"})
	submit(c, "owner", "duplicate")
	if path := os.Getenv("SENTRY_BOUNDED_TRACE_OUT"); path != "" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(executable)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.MarshalIndent(map[string]any{"format": "drost.sentry.bounded-conformance.v1", "catalog": s.Catalog().Kind, "writers": max(1, s.Catalog().WriterLanes), "binary_sha256": fmt.Sprintf("%x", h.Sum(nil)), "steps": steps}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = out.Write(append(data, '\n'))
		out.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d observed bounded settlement steps", len(steps))
}
