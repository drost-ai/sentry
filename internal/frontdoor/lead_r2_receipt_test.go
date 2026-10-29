package frontdoor

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/drost-ai/sentry/internal/emergency"
	"net/http"
	"testing"
)

func TestLeadR2ReceiptReadWaitsForDurability(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	id := emergency.NewRestorationID()
	if _, err := h.srv.Activate(context.Background(), h.activation(1, id, nil)); err != nil {
		t.Fatal(err)
	}
	restore := failWrites(t, true, true)
	defer restore()
	receipt, err := h.srv.Retire(h.retirement(1, id))
	if !errors.Is(err, ErrPending) || receipt != "" {
		t.Fatalf("retirement result must be pending: %v", err)
	}
	res, err := http.Get("http://" + h.srv.ControlAddr().String() + "/v1/receipts/" + id)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var result struct {
		Receipt string `json:"receipt"`
	}
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode == http.StatusOK && result.Receipt != "" {
		t.Error("receipt lookup published a closure while both retirement writes remain pending")
	}
	restore()
	want, err := h.srv.Retire(h.retirement(1, id))
	if err != nil || want == "" {
		t.Fatalf("durable retry failed: %v", err)
	}
	res2, err := http.Get("http://" + h.srv.ControlAddr().String() + "/v1/receipts/" + id)
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	var ready struct {
		Receipt string `json:"receipt"`
	}
	if err := json.NewDecoder(res2.Body).Decode(&ready); err != nil {
		t.Fatal(err)
	}
	if res2.StatusCode != http.StatusOK || ready.Receipt != want {
		t.Fatal("durable receipt not available after recovery")
	}
}
