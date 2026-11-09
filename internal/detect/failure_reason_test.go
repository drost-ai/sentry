package detect

import (
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
	"testing"
)

func TestFailureReasonDoesNotExposeEvidenceOrErrorText(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{{store.ErrIntegrity, "integrity"}, {catalog.ErrDuplicateGroupedKey, "duplicate_grouped_key"}, {catalog.ErrGroupChanged, "group_changed"}, {work.ErrLeaseLost, "lease_lost"}} {
		if got := failureReason(fmt.Errorf("private sensor content: %w", c.err)); got != c.want {
			t.Fatal(got, c.want)
		}
	}
	if got := failureReason(errors.New("secret evidence value")); got != "unclassified" {
		t.Fatal("unknown evidence-bearing error disclosed", got)
	}
}

func TestFailureStageNeverIncludesWrappedEvidenceText(t *testing.T) {
	err := &batchFailure{stage: "load", err: fmt.Errorf("secret credential: %w", store.ErrIntegrity)}
	if failureStage(err) != "load" || failureReason(err) != "integrity" || err.Error() != "detector load failed" || !errors.Is(err, store.ErrIntegrity) {
		t.Fatal("safe metadata lost classification or disclosed private text")
	}
}
