package store

import (
	"os"
	"strings"
	"testing"
)

func TestLeadOldWriterRejectsNewReplayState(t *testing.T) {
	dir := os.Getenv("SENTRY_LEAD_STATE_DIR")
	if dir == "" {
		t.Skip("isolated cross-version helper")
	}
	e := env{dir: dir, keyFile: os.Getenv("SENTRY_LEAD_KEY_FILE"), runtimeDSN: os.Getenv("SENTRY_LEAD_RUNTIME_DSN")}
	s, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation})
	if err != nil {
		if strings.Contains(err.Error(), "unsupported catalog schema") {
			return
		}
		t.Fatalf("unexpected old-writer open error: %v", err)
	}
	defer s.Close()
	const ep = "replayepoch0000aaaa1"
	r, err := s.CommitRecord(binding, makeRecord(ep, 2, "/late", nil, nil, nil), project)
	t.Fatalf("old schema3 writer opened settled catalog; declared-absent sequence2 commit receipt=%+v error=%v", r, err)
}
