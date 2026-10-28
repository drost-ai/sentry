package action

import (
	"errors"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

// E03-A33 (SC-12, SL2-01): which acknowledgments a platform accepts, by
// its recovery history. A platform never restored accepts the E01/E02
// forms and refuses a set of a restored history; a restored one accepts
// only executor-ack v2 naming its own history.
func TestAcknowledgmentsAreBoundToTheRecoveryHistory(t *testing.T) {
	v1 := contract.ExecutorAck{Format: contract.FormatExecutorAck}
	v2 := func(inc string) contract.ExecutorAck {
		return contract.ExecutorAck{Format: contract.FormatExecutorAckV2, Incarnation: inc}
	}
	for _, c := range []struct {
		name   string
		ack    contract.ExecutorAck
		inc    string
		reason string
	}{
		{"never restored, v1", v1, "", ""},
		{"never restored, v2 (membership)", v2(""), "", ""},
		{"never restored, a restored history's set", v2("mg_a"), "", "other_recovery_history"},
		{"restored, v1", v1, "mg_b", "restore_incarnation_required"},
		{"restored, v2 without a history", v2(""), "mg_b", "restore_incarnation_required"},
		{"restored, v2 naming another history", v2("mg_a"), "mg_b", "other_recovery_history"},
		{"restored, v2 naming this history", v2("mg_b"), "mg_b", ""},
	} {
		err := boundToHistory(c.ack, c.inc)
		var apiErr *contract.APIError
		switch {
		case c.reason == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.reason != "" && (!errors.As(err, &apiErr) || apiErr.Code != contract.ErrStaleRevision || apiErr.Details["reason"] != c.reason):
			t.Errorf("%s: %v, want stale_revision %s", c.name, err, c.reason)
		}
	}
}
