package localctl

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestCaptureVerificationUsesScopedOrdinaryEndpoints(t *testing.T) {
	e := testenv.Start(t, testenv.Options{Archive: "local"})
	p := &Profile{Installation: testenv.Installation, Mode: ModeNative, StateDir: t.TempDir(),
		Platform: PlatformProfile{Listen: e.PlatformAddr}, Target: TargetProfile{ID: testenv.Target}}
	dir := p.Layout().SecretsClients
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "admin.token"), []byte(e.AdminToken), 0600); err != nil {
		t.Fatal(err)
	}
	f := &captureComposeEffects{active: p}
	c := captureTransition{Installation: p.Installation, ReviewSHA256: sha256Hex([]byte("synthetic calibration"))}
	if _, err := f.captureRetention(t.Context(), c, false); err == nil {
		t.Fatal("an unconfigured archive qualified for the capture switch")
	}
	policy, err := f.captureRetention(t.Context(), c, true)
	if err != nil {
		t.Fatal(err)
	}
	if policy.Revision != 1 || policy.RawSeconds != 3600 || !policy.Enabled || policy.Scope.Installation != p.Installation {
		t.Fatalf("wrong deployed retention policy: %+v", policy)
	}
	same, err := f.captureRetention(t.Context(), c, true)
	if err != nil || same.Revision != policy.Revision || same.PlanID != policy.PlanID {
		t.Fatalf("reopened stage changed retention: %v", err)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.GatewayURL()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	id := reply.Header.Get("Sentry-Request-Id")
	reply.Body.Close()
	if !contract.ValidID("rq", id) {
		t.Fatal("fixture gateway did not return a request identifier")
	}
	if _, err := f.readReceipt(t.Context(), e.AdminClient(), id); apiclient.Code(err) != contract.ErrForbiddenRole {
		t.Fatalf("test did not exercise the ordinary API authority distinction: %v", err)
	}
	receipt, err := f.awaitReceipt(t.Context(), c, id)
	if err != nil || receipt.RequestID != id || !contract.ValidEvidenceID(receipt.FinalEvidenceID) {
		t.Fatalf("temporary reader did not verify the actual recorded exchange: %v", err)
	}
	var list contract.GrantList
	if err := e.AdminClient().Do(t.Context(), http.MethodGet, "/v1/admin/grants", nil, &list); err != nil {
		t.Fatal(err)
	}
	for _, grant := range list.Grants {
		if grant.Note == captureCredentialNote(c) && grant.EffectiveAt(time.Now()) == nil {
			t.Fatalf("capture left a standing temporary grant: %s", grant.GrantID)
		}
	}
}
