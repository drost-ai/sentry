package q01bench

import (
	"github.com/drost-ai/sentry/internal/gateway/spool"
	"testing"
)

func TestLeadQR2RejectedGapDoesNotExplainAnsweredMissing(t *testing.T) {
	w := window{Start: at(0), End: at(10), StartSeq: 0, EndSeq: 10, DrainSeq: 20}
	offers := []offer{
		{Kind: kindHTTP, Key: "rq_refused", At: at(1), Failed: true, Status: 503},
		{Kind: kindHTTP, Key: "rq_answered_missing", At: at(2), Status: 200},
	}
	gaps := map[string]spool.GapCount{spool.GapCapacity: {Requests: 1, Rejected: 1, Forwarded: 0}}
	got, _ := classifyHTTP(offers, map[string]*httpEvidence{}, w, map[string]spoolHold{}, map[string]bool{}, gaps, 10)
	if got.Rejected != 1 || got.Missing != 1 || got.Unexplained != 1 {
		t.Fatalf("a declared rejection belongs to the rejected request, not the answered missing request: %+v", got)
	}
}
