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
