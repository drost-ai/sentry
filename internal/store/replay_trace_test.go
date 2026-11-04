package store

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

type replayTraceStep struct {
	Op             string   `json:"op"`
	Seq            uint64   `json:"seq"`
	Value          string   `json:"value"`
	Actor          string   `json:"actor"`
	Key            string   `json:"key"`
	Through        uint64   `json:"through"`
	Missing        []uint64 `json:"missing"`
	Result         string   `json:"result"`
	ReceiptFloor   uint64   `json:"receipt_floor"`
	RequestHistory int      `json:"request_history"`
	Fingerprint    string   `json:"fingerprint"`
	History        int      `json:"history"`
	Floor          uint64   `json:"floor"`
	Rows           []string `json:"rows"`
	Absent         []uint64 `json:"absent"`
}

// This trace observes actual Store results, including durable reopen and the
// restore-incarnation primitive. It is consumed by ReplayConformance.tla.
// The restore fixture uses the current logical snapshot; it does not claim
// to qualify physical backup copying or an external archive restore.
func TestReplayProtocolTrace(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer func() { s.Close() }()
	if _, err := s.RegisterEpoch(binding, replayEpoch); err != nil {
		t.Fatal(err)
	}
	histories := map[string]int{"": 0}
	var steps []replayTraceStep
	record := func(seq uint64, value string) *contract.ProducerRecord {
		return makeRecord(replayEpoch, seq, "/trace/"+value, nil, nil, nil)
	}
	emit := func(x replayTraceStep) {
		state, err := s.ProducerState(binding)
		if err != nil {
			t.Fatal(err)
		}
		if len(state.Epochs) != 1 {
			t.Fatalf("unexpected source epochs: %d", len(state.Epochs))
		}
		var found bool
		x.History, found = histories[state.RestoreIncarnation]
		if !found {
			t.Fatal("unmapped history")
		}
		x.Floor = state.Epochs[0].ReplayFloor
		for seq := uint64(1); seq <= 4; seq++ {
			rec, _, err := s.RawRecord(record(seq, "a").Identity.EvidenceID())
			if errors.Is(err, os.ErrNotExist) {
				x.Rows = append(x.Rows, "NONE")
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			value := strings.TrimPrefix(rec.HTTP.Request.RequestURI, "/trace/")
			if value != "a" && value != "b" {
				t.Fatal("unexpected synthetic content")
			}
			x.Rows = append(x.Rows, value)
		}
		absent, err := s.SettledAbsent(binding, replayEpoch)
		if err != nil {
			t.Fatal(err)
		}
		x.Absent = []uint64{}
		for _, r := range absent {
			if r.To > 4 {
				t.Fatal("unexpected absent range")
			}
			for seq := r.From; seq <= r.To; seq++ {
				x.Absent = append(x.Absent, seq)
			}
		}
		if x.Missing == nil {
			x.Missing = []uint64{}
		}
		steps = append(steps, x)
	}
	submit := func(seq uint64, value, want string) {
		receipt, err := s.CommitRecord(binding, record(seq, value), project)
		result := "accepted"
		if err != nil {
			result = apiCode(err)
		} else if receipt.Duplicate {
			result = "duplicate"
		}
		if result != want {
			t.Fatalf("submit %d/%s: %s, want %s", seq, value, result, want)
		}
		emit(replayTraceStep{Op: "submit", Seq: seq, Value: value, Result: result})
	}
	var pending contract.ProducerSettlement
	var actor string
	fingerprints := map[string]string{}
	prepare := func(key string, through uint64, missing []uint64, who string, reasons ...string) {
		pending = settlement(through, "trace-key-"+key, s.Incarnation())
		reason := contract.AbsentLost
		if len(reasons) > 0 {
			reason = reasons[0]
		}
		for _, seq := range missing {
			pending.Absent = append(pending.Absent, absentRun(seq, seq, reason))
		}
		canonical, err := json.Marshal(pending)
		if err != nil {
			t.Fatal(err)
		}
		digest := fmt.Sprintf("%x", sha256.Sum256(canonical))
		fp, found := fingerprints[digest]
		if !found {
			fp = fmt.Sprintf("f%d", len(fingerprints)+1)
			fingerprints[digest] = fp
		}
		actor = who
		sourceLabel := who
		if who == "same-source-credential" {
			sourceLabel = "owner"
		}
		emit(replayTraceStep{Fingerprint: fp, Op: "prepare", Actor: sourceLabel, Key: key, Through: through, Missing: missing, RequestHistory: histories[pending.RestoreIncarnation]})
	}
	settle := func(want string) {
		source := binding
		if actor == "same-source-credential" {
			source.Principal = "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
		}
		if actor == "other" {
			source.Principal = "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
			source.Producer = "gw-other"
		}
		receipt, err := s.Settle(source, pending)
		result := "accepted"
		if err != nil {
			result = apiCode(err)
		} else if receipt.Duplicate {
			result = "duplicate"
		}
		if result != want {
			t.Fatalf("settle: %s, want %s", result, want)
		}
		emit(replayTraceStep{Op: "settle", Result: result, ReceiptFloor: receipt.ReplayFloor})
	}
	restart := func() {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = e.open(t, nil)
		emit(replayTraceStep{Op: "restart"})
	}
	submit(1, "a", "accepted")
	submit(1, "a", "duplicate")
	submit(1, "b", "identity_conflict")
	prepare("k1", 2, []uint64{2}, "owner")
	settle("accepted")
	restart() // the client lost the first response and now replays its key
	prepare("k1", 2, []uint64{2}, "owner")
	settle("duplicate")
	prepare("k1", 2, []uint64{2}, "same-source-credential")
	settle("duplicate")
	prepare("k1", 2, []uint64{2}, "owner", contract.AbsentRejected)
	settle("idempotency_conflict")
	prepare("k1", 3, []uint64{3}, "owner")
	settle("idempotency_conflict")
	prepare("k3", 2, nil, "owner")
	settle("duplicate") // new no-op key is still bound
	prepare("k3", 3, []uint64{3}, "owner")
	settle("idempotency_conflict")
	submit(2, "a", "replay_below_floor")
	prepare("k2", 3, nil, "owner")
	settle("conflict/settlement_incomplete")
	emit(replayTraceStep{Op: "snapshot"})
	prepare("k2", 3, []uint64{3}, "owner")
	restoreID := "rs_replay_trace"
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: restoreID})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	histories[restoreID] = 1
	emit(replayTraceStep{Op: "restore"})
	settle("conflict/stale_incarnation")
	prepare("k1", 3, []uint64{3}, "owner")
	settle("accepted")
	prepare("k1", 3, []uint64{3}, "owner")
	settle("duplicate")
	submit(3, "a", "replay_below_floor")
	submit(4, "b", "accepted")
	prepare("k2", 4, nil, "other")
	settle("conflict/epoch_unregistered")
	restart()
	prepare("k2", 4, nil, "owner")
	settle("accepted")
	prepare("k1", 3, []uint64{3}, "owner")
	settle("duplicate")
	if path := os.Getenv("SENTRY_REPLAY_TRACE_OUT"); path != "" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		binary, err := os.Open(executable)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.New()
		_, err = io.Copy(hash, binary)
		binary.Close()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.MarshalIndent(struct {
			BinarySHA256 string            `json:"binary_sha256"`
			Format       string            `json:"format"`
			Catalog      string            `json:"catalog"`
			Writers      int               `json:"writers"`
			Steps        []replayTraceStep `json:"steps"`
		}{fmt.Sprintf("%x", hash.Sum(nil)), "drost.sentry.replay-conformance.v1", s.Catalog().Kind, max(1, s.Catalog().WriterLanes), steps}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(append(raw, '\n')); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d observed protocol steps on %s with %d writer lane(s)", len(steps), s.Catalog().Kind, max(1, s.Catalog().WriterLanes))
}
