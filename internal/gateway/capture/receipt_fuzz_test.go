package capture

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// FuzzReceiptVerify: receipt parsing never panics, a receipt is verified
// only with the MAC for exactly this target, request and attempt, and a
// verified receipt cannot be verified twice.
func FuzzReceiptVerify(f *testing.F) {
	secret := []byte("fuzz-receipt-secret")
	now := time.Unix(1_800_000_000, 0)
	good := fmt.Sprintf("v1;id=r1;backend=b;pod_uid=p;ts=%d;mac=%s", now.Unix(), ReceiptMAC(secret, "demo-web", "rq_x", 1, "r1", "b", "p", now.Unix()))
	f.Add(good, 1)
	f.Add("v1;id=;backend=b;ts=1;mac=00", 1)
	f.Add("v2;id=a", 2)
	f.Add("v1;id=r1;id=r2", 1)
	f.Fuzz(func(t *testing.T, header string, attempt int) {
		v := NewReceiptVerifier(secret, true)
		v.now = func() time.Time { return now }
		h := http.Header{}
		h.Set(IngressReceiptHeader, header)
		r := v.Verify("demo-web", "rq_x", attempt, h)
		switch r.State {
		case contract.ReceiptVerified:
			if header != good || attempt != 1 {
				t.Fatalf("verified a receipt that is not the one minted: %q attempt %d", header, attempt)
			}
			if again := v.Verify("demo-web", "rq_x", attempt, h); again.State != contract.ReceiptReplayed {
				t.Fatalf("second use: %+v", again)
			}
		case contract.ReceiptInvalid, contract.ReceiptReplayed, contract.ReceiptMissing:
		default:
			t.Fatalf("state %q", r.State)
		}
	})
}
