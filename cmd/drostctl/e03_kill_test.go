package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// E03-A12/A13 (SC-05): batched delivery across real process crashes. The
// platform is SIGKILLed while gateways deliver batches (lost responses,
// interrupted group commits), then a gateway is SIGKILLed while it holds
// sealed records. Every request that received a response is evidenced by
// exactly one final transaction record found by its request ID, except
// captures the killed gateway had not yet sealed, which its restart
// accounts for as an abandoned_in_flight capture gap; no sequence is
// skipped and nothing is recorded twice.
func TestBatchedDeliverySurvivesProcessKills(t *testing.T) {
	if testing.Short() {
		t.Skip("real processes")
	}
	work := t.TempDir()
	bin := filepath.Join(work, "bin")
	buildBinaries(t, bin)
	dir := filepath.Join(work, "foundation")
	os.Mkdir(dir, 0o700)
	profile := writeEdgeProfile(t, dir, bin, "two-gateway", func(p map[string]any) {
		p["installation"] = "e03-kills"
		p["edge"].(map[string]any)["diagnostics"] = map[string]any{"delivery_trace": true}
	})
	if out, err := drostctl(t, bin, "apply", "-profile", profile, "-auto-approve"); err != nil {
		t.Fatalf("apply: %v %s", err, out)
	}
	t.Cleanup(func() { drostctl(t, bin, "stop", "-profile", profile) })
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
		t.Fatalf("start: %v %s", err, out)
	}
	state := filepath.Join(dir, ".state")
	op := &operator{t: t, bin: bin, profile: profile, state: state}
	var prof map[string]any
	data, _ := os.ReadFile(profile)
	json.Unmarshal(data, &prof)
	extra := prof["edge"].(map[string]any)["extra_gateways"].([]any)[0].(map[string]any)
	gws := []string{prof["gateway"].(map[string]any)["listen"].(string), extra["listen"].(string)}
	pool := x509.NewCertPool()
	ca, _ := os.ReadFile(filepath.Join(state, "secrets", "clients", "edge-ca.pem"))
	pool.AppendCertsFromPEM(ca)
	clients := []*http.Client{}
	for range gws {
		clients = append(clients, &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, MaxConnsPerHost: 1,
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"h2"}}}})
	}
	readerTok, _ := os.ReadFile(filepath.Join(state, "secrets", "clients", "reader.token"))
	reader := strings.TrimSpace(string(readerTok))

	// burst sends n requests over the given gateways with 20 workers and
	// calls at(i) before request i; it returns the request IDs of answered
	// requests per gateway.
	burst := func(n int, gateways []int, at func(i int)) map[int][]string {
		var mu sync.Mutex
		ids := map[int][]string{}
		next := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < 20; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range next {
					g := gateways[i%len(gateways)]
					resp, err := clients[g].Get(fmt.Sprintf("https://%s/api/items/%d", gws[g], i%10))
					if err != nil {
						continue
					}
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					if id := resp.Header.Get("Sentry-Request-Id"); resp.StatusCode == 200 && id != "" {
						mu.Lock()
						ids[g] = append(ids[g], id)
						mu.Unlock()
					}
				}
			}()
		}
		for i := 0; i < n; i++ {
			if at != nil {
				at(i)
			}
			next <- i
		}
		close(next)
		wg.Wait()
		return ids
	}
	type txView struct {
		State           string `json:"state"`
		FinalEvidenceID string `json:"final_evidence_id"`
	}
	// final waits until each request ID has a final transaction and
	// returns the IDs that never got one by the deadline.
	final := func(ids []string, deadline time.Duration) (missing []string, evidence map[string]string) {
		evidence = map[string]string{}
		end := time.Now().Add(deadline)
		pending := append([]string(nil), ids...)
		for len(pending) > 0 && time.Now().Before(end) {
			var still []string
			for _, id := range pending {
				var v txView
				if code, _ := op.try(reader, "GET", "/v1/transactions/"+id+"?target=demo-web", nil, &v); code == 200 && v.State == "final" {
					evidence[id] = v.FinalEvidenceID
					continue
				}
				still = append(still, id)
			}
			pending = still
			if len(pending) > 0 {
				time.Sleep(500 * time.Millisecond)
			}
		}
		return pending, evidence
	}
	restart := func(name string) {
		pid := op.pid(name)
		syscall.Kill(pid, syscall.SIGKILL)
		for i := 0; i < 50 && syscall.Kill(pid, 0) == nil; i++ {
			time.Sleep(100 * time.Millisecond)
		}
		os.Remove(filepath.Join(state, "run", name+".pid"))
	}

	// 1. The platform dies mid-delivery.
	killed := false
	ids := burst(300, []int{0, 1}, func(i int) {
		if i == 120 && !killed {
			killed = true
			restart("platform")
			go func() {
				time.Sleep(time.Second)
				if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
					t.Errorf("restart platform: %v %s", err, out)
				}
			}()
		}
	})
	all := append(append([]string{}, ids[0]...), ids[1]...)
	missing, ev := final(all, 120*time.Second)
	if len(missing) > 0 {
		var body map[string]any
		code, err := op.try(reader, "GET", "/v1/transactions/"+missing[0]+"?target=demo-web", nil, &body)
		logs, _ := os.ReadFile(filepath.Join(state, "logs", "platform.log"))
		t.Fatalf("after the platform kill, %d of %d answered requests have no final record (e.g. %s: %d %v %v)\nplatform log tail: %s", len(missing), len(all), missing[0], code, err, body, tail(logs, 2000))
	}
	seen := map[string]bool{}
	for _, e := range ev {
		if seen[e] {
			t.Fatalf("two requests share final evidence %s", e)
		}
		seen[e] = true
	}
	t.Logf("platform kill: %d answered requests, every one final", len(all))

	// 2. Gateway gw-1 dies while holding sealed, undelivered records.
	gwKilled := false
	mark2 := time.Now().Add(-time.Second)
	ids2 := burst(300, []int{0, 1}, func(i int) {
		if i == 150 && !gwKilled {
			gwKilled = true
			restart("gateway")
		}
	})
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
		t.Fatalf("restart gw-1: %v %s", err, out)
	}
	missing2, ev2 := final(append(append([]string{}, ids2[0]...), ids2[1]...), 40*time.Second)
	for _, id := range missing2 {
		for _, gw2 := range ids2[1] {
			if id == gw2 {
				t.Fatalf("a gw-2 request has no final record after gw-1's kill: %s", id)
			}
		}
	}
	// The restarted gw-1 accounts for the captures it had not sealed.
	var page struct {
		Observations []struct {
			Kind     string `json:"kind"`
			Identity struct {
				Producer string `json:"producer"`
			} `json:"identity"`
			Gap *struct {
				Reason   string `json:"reason"`
				Requests int64  `json:"requests"`
			} `json:"gap"`
		} `json:"observations"`
	}
	if code := op.call(reader, "POST", "/v1/observations/query", map[string]any{"target": "demo-web", "since": mark2.UTC().Format(time.RFC3339Nano), "kinds": []string{"capture_gap"}, "limit": 200}, &page); code != 200 {
		t.Fatalf("gap query: %d", code)
	}
	var abandoned int64
	for _, o := range page.Observations {
		if o.Kind == "capture_gap" && o.Gap != nil && o.Gap.Reason == "abandoned_in_flight" && o.Identity.Producer == "gw-1" {
			abandoned += o.Gap.Requests
		}
	}
	if int64(len(missing2)) > abandoned {
		logs, _ := os.ReadFile(filepath.Join(state, "logs", "gateway.log"))
		traces, _ := os.ReadFile(filepath.Join(state, "gateway-state", "delivery-trace.jsonl"))
		sealed, _ := os.ReadDir(filepath.Join(state, "gateway-state", "sealed"))
		open, _ := os.ReadDir(filepath.Join(state, "gateway-state", "open"))
		tok, _ := os.ReadFile(filepath.Join(state, "secrets", "gateway", "producer.token"))
		var ps map[string]any
		op.call(strings.TrimSpace(string(tok)), "GET", "/v1/producer/state", nil, &ps)
		var tx map[string]any
		op.try(reader, "GET", "/v1/transactions/"+missing2[0]+"?target=demo-web", nil, &tx)
		t.Fatalf("%d answered gw-1 requests have no final record but gw-1 accounts for %d abandoned captures; gw-1 traces %d lines, sealed files %d, open files %d; producer state %v; first missing %s: %v\ngateway log tail: %s", len(missing2), abandoned, strings.Count(string(traces), "\n"), len(sealed), len(open), ps, missing2[0], tx, tail(logs, 600))
	}
	for _, e := range ev2 {
		if seen[e] {
			t.Fatalf("final evidence %s reused", e)
		}
		seen[e] = true
	}
	// No producer sequence was skipped or committed twice.
	var stateDoc struct {
		Epochs []struct {
			Producer       string `json:"producer"`
			LastSequence   uint64 `json:"last_sequence"`
			CommittedCount uint64 `json:"committed_count"`
		} `json:"epochs"`
	}
	for _, name := range []string{"gw-1", "gw-2"} {
		tok, _ := os.ReadFile(filepath.Join(state, "secrets", producerSecretDir(name), "producer.token"))
		op.call(strings.TrimSpace(string(tok)), "GET", "/v1/producer/state", nil, &stateDoc)
		for _, e := range stateDoc.Epochs {
			if e.CommittedCount != e.LastSequence {
				t.Errorf("%s epoch: %d committed, last sequence %d", name, e.CommittedCount, e.LastSequence)
			}
		}
	}
	t.Logf("gateway kill: %d answered, %d final, %d without a final record; gw-1 recorded %d abandoned captures", len(ids2[0])+len(ids2[1]), len(ev2), len(missing2), abandoned)
}

func producerSecretDir(name string) string {
	if name == "gw-1" {
		return "gateway"
	}
	return "gateway-" + name
}

func tail(b []byte, n int) string {
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}
