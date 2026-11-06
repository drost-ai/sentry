package store

import (
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

// Exports for this package's external tests (package store_test), which
// may import packages that import the store (migrate).

// TestEnv is a store's test state on the configured catalog.
type TestEnv struct{ e env }

func NewTestEnv(t *testing.T) TestEnv                          { return TestEnv{newEnv(t)} }
func (x TestEnv) Open(t *testing.T) *Store                     { return x.e.open(t, nil) }
func (x TestEnv) KeyFile() string                              { return x.e.keyFile }
func (x TestEnv) Postgres() bool                               { return x.e.postgres() }
func (x TestEnv) Installation() string                         { return testInstallation }
func DemoteForTest(t *testing.T, s *Store, ids ...string)      { demote(t, s, ids...) }
func EnvelopeForTest(t *testing.T, s *Store, id string) []byte { return envelopeOf(t, s, id) }
func NoProblemsForTest(t *testing.T, s *Store)                 { noProblems(t, s) }
func CommitSensorForTest(t *testing.T, s *Store, seq uint64) string {
	return commitSensor(t, s, seq)
}
func StageAndCommitForTest(t *testing.T, s *Store, seq uint64, body []byte) contract.RecordReceipt {
	return stageAndCommit(t, s, seq, body)
}

// SettleSensorForTest settles the layout test sensor producer's epoch.
func SettleSensorForTest(s *Store, through uint64, key, incarnation string, absent ...contract.AbsentInterval) (contract.SettlementReceipt, error) {
	p := settlement(through, key, incarnation, absent...)
	p.Epoch = layoutEpoch
	return s.Settle(layoutSensor, p)
}

// CommitSensorErrForTest commits the layout test sensor producer's record
// at seq and returns its per-record error.
func CommitSensorErrForTest(s *Store, seq uint64) error {
	res, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(seq)}, nil)
	if err != nil {
		return err
	}
	return res[0].Err
}

// SensorReplayFloorForTest is the layout test sensor epoch's replay floor.
func SensorReplayFloorForTest(t *testing.T, s *Store) uint64 {
	st, err := s.ProducerState(layoutSensor)
	if err != nil || len(st.Epochs) != 1 {
		t.Fatalf("sensor producer state %+v %v", st, err)
	}
	return st.Epochs[0].ReplayFloor
}

// APICodeForTest is an error's code and reason ("code/reason").
func APICodeForTest(err error) string { return apiCode(err) }

// InstallRecordCohortForTest materializes cohort-backed terminal sensor rows.
// It bypasses domain retention only inside store-level representation tests.
func InstallRecordCohortForTest(t *testing.T, s *Store, ids []string) (string, []byte, map[string][]byte) {
	return installRecordCohort(t, s, ids)
}

func CommitLinkedSensorForTest(t *testing.T, s *Store, seq uint64) string {
	return linkedSensor(t, s, seq)
}

// EnableSharedPayloadsForTest enables experimental file admission before a
// representation test publishes records. It is not part of a shipped binary.
func EnableSharedPayloadsForTest(s *Store) { s.sharedPayloads = true }

func StageInlineAndCommitForTest(t *testing.T, s *Store, seq uint64, body []byte) contract.RecordReceipt {
	t.Helper()
	epoch := contract.NewEpoch()
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	out, err := s.StageBlobs(binding, []InlineBlob{{Epoch: epoch, Seq: seq, Part: contract.PartRequestBody, SHA256: digest(body), Data: body}})
	if err != nil || len(out) != 1 || out[0].Err != nil {
		t.Fatal("inline shared stage", out, err)
	}
	receipt, err := s.CommitRecord(binding, makeRecord(epoch, seq, "/inline-backup", nil, body, nil), project)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}
