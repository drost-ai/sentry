package producerhistory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

func TestWorkerRetriesExactRequestAfterResponseLoss(t *testing.T) {
	for _, bounded := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "bounded"}[bounded], func(t *testing.T) { workerRetriesExactRequestAfterResponseLoss(t, bounded) })
	}
}
func workerRetriesExactRequestAfterResponseLoss(t *testing.T, bounded bool) {
	var local State
	var sent []contract.ProducerSettlement
	var mu sync.Mutex
	floor := uint64(0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/capabilities":
			json.NewEncoder(w).Encode(contract.Capabilities{Installation: "fixture", Capabilities: []contract.CapabilityEntry{{ID: "evidence.replay_settlement", Status: contract.StatusImplemented}}})
		case "/v1/producer/state":
			r := remote("", floor)
			if bounded {
				r.SettlementFormats = []string{contract.FormatProducerSettlementV2}
			}
			json.NewEncoder(w).Encode(r)
		case "/v1/producer/settlements":
			var req contract.ProducerSettlement
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				return
			}
			sent = append(sent, req)
			floor = req.SettledThrough
			if len(sent) == 1 {
				c, _, _ := w.(http.Hijacker).Hijack()
				c.Close()
				return
			}
			json.NewEncoder(w).Encode(contract.SettlementReceipt{Format: contract.FormatSettlementReceipt, Epoch: req.Epoch, ReplayFloor: floor, SettledAt: time.Now(), Duplicate: true})
		default:
			t.Errorf("unexpected route %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	client := apiclient.New(srv.URL, "test", nil)
	worker := Worker{Client: func() *apiclient.Client { return client }, Prefix: "/v1/producer", Installation: "fixture", Local: Local{
		Epoch: func() string { return scope.Epoch },
		Prepare: func(r contract.ProducerState) (*contract.ProducerSettlement, error) {
			return local.Prepare(r, scope, 3)
		},
		Confirm: func(r contract.ProducerSettlement, v contract.SettlementReceipt) error { return local.Confirm(r, v) },
		Refine:  func(r contract.ProducerSettlement, m []Missing) error { return local.Refine(r, m, 3) }, Rebase: local.Rebase,
	}}
	if err := worker.Step(context.Background()); err == nil {
		t.Fatal("lost response was accepted")
	}
	if local.Pending == nil {
		t.Fatal("lost response discarded retry state")
	}
	local = persisted(t, local)
	if err := worker.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if local.Pending != nil || len(sent) != 2 || !reflect.DeepEqual(sent[0], sent[1]) {
		t.Fatalf("retry was not exact: %+v", sent)
	}
}

func TestWorkerDoesNotWriteToForeignInstallationOrSource(t *testing.T) {
	for _, other := range []string{"installation", "source"} {
		t.Run(other, func(t *testing.T) {
			var writes atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					writes.Add(1)
					w.WriteHeader(500)
					return
				}
				if r.URL.Path == "/v1/capabilities" {
					inst := "fixture"
					if other == "installation" {
						inst = "foreign"
					}
					json.NewEncoder(w).Encode(contract.Capabilities{Installation: inst, Capabilities: []contract.CapabilityEntry{{ID: "evidence.replay_settlement", Status: contract.StatusImplemented}}})
					return
				}
				v := remote("", 0)
				v.Target = "foreign"
				v.Epochs = nil
				json.NewEncoder(w).Encode(v)
			}))
			defer srv.Close()
			var local State
			client := apiclient.New(srv.URL, "test", nil)
			worker := Worker{Client: func() *apiclient.Client { return client }, Prefix: "/v1/producer", Installation: "fixture", Local: Local{Epoch: func() string { return scope.Epoch }, Prepare: func(r contract.ProducerState) (*contract.ProducerSettlement, error) {
				return local.Prepare(r, scope, 3)
			}}}
			if err := worker.Step(context.Background()); err == nil || writes.Load() != 0 {
				t.Fatalf("foreign scope: error %v writes %d", err, writes.Load())
			}
		})
	}
}

func TestSettlementWorkerJoinsAnInterruptedRequest(t *testing.T) {
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/capabilities" {
			json.NewEncoder(w).Encode(contract.Capabilities{Installation: "fixture", Capabilities: []contract.CapabilityEntry{{ID: "evidence.replay_settlement", Status: contract.StatusImplemented}}})
			return
		}
		close(started)
		<-r.Context().Done()
	}))
	defer srv.Close()
	client := apiclient.New(srv.URL, "test", nil)
	worker := Worker{Client: func() *apiclient.Client { return client }, Prefix: "/v1/producer", Installation: "fixture"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { worker.Run(ctx); close(done) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not issue request")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker left request running")
	}
}
