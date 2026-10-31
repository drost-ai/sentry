package kube

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

const (
	podA  = "28d64e45-61d4-4593-b454-95b142203ce4"
	podB  = "3f6f2a1e-1111-4b6a-9e0e-8a2b3c4d5e6f"
	ctrA1 = "containerd://9395c80134d2195893d44ae1b7c3c2a9c11381e3d44d583bf1c77e027dd3c962"
	ctrA2 = "containerd://1111c80134d2195893d44ae1b7c3c2a9c11381e3d44d583bf1c77e027dd3c962"
	ctrB1 = "containerd://2222c80134d2195893d44ae1b7c3c2a9c11381e3d44d583bf1c77e027dd3c962"
)

func pod(uid, name, rv string, statuses ...ContainerStatus) Pod {
	var p Pod
	p.Metadata = ObjectMeta{UID: uid, Name: name, Namespace: "e05-app-a", ResourceVersion: rv}
	p.Spec.NodeName = "w1"
	p.Status.Phase = "Running"
	p.Status.ContainerStatuses = statuses
	return p
}

func running(id string, restarts int) ContainerStatus {
	cs := ContainerStatus{Name: "app", ContainerID: id, RestartCount: restarts}
	cs.State.Running = &struct {
		StartedAt time.Time `json:"startedAt"`
	}{time.Date(2026, 10, 29, 16, 0, 0, 0, time.UTC)}
	return cs
}

// fakeAPI serves list and watch of pods; each watch call takes its next
// scripted response.
type fakeAPI struct {
	mu      sync.Mutex
	list    []Pod
	listRV  string
	watches []func(w http.ResponseWriter)
	lists   int
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(401)
		return
	}
	switch {
	case r.URL.Path == "/api/v1/namespaces/kube-system":
		fmt.Fprint(w, `{"metadata":{"name":"kube-system","uid":"9d2643e6-2801-41b6-815c-f53dc14edde8"}}`)
	case r.URL.Path == "/api/v1/pods" && r.URL.Query().Get("watch") == "":
		if r.URL.Query().Get("fieldSelector") != "spec.nodeName=w1" {
			w.WriteHeader(400)
			return
		}
		f.lists++
		json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]string{"resourceVersion": f.listRV}, "items": f.list})
	case r.URL.Path == "/api/v1/pods":
		if len(f.watches) == 0 {
			<-r.Context().Done()
			return
		}
		next := f.watches[0]
		f.watches = f.watches[1:]
		next(w)
	default:
		w.WriteHeader(404)
	}
}

func event(typ string, p Pod) string {
	b, _ := json.Marshal(map[string]any{"type": typ, "object": p})
	return string(b) + "\n"
}

func TestWatchRelistAfterExpiryMarksMissedDeletions(t *testing.T) {
	api := &fakeAPI{list: []Pod{pod(podA, "a", "10", running(ctrA1, 0)), pod(podB, "b", "11", running(ctrB1, 0))}, listRV: "11"}
	// Watch 1: pod A's container restarts (new instance), then the stream
	// ends. Watch 2: the resource version expired (410). After relisting,
	// pod B is gone (deleted while the watch was down).
	restarted := pod(podA, "a", "12", running(ctrA2, 1))
	restarted.Status.ContainerStatuses[0].LastState.Terminated = &struct {
		StartedAt   time.Time `json:"startedAt"`
		FinishedAt  time.Time `json:"finishedAt"`
		ContainerID string    `json:"containerID"`
	}{time.Date(2026, 10, 29, 16, 0, 0, 0, time.UTC), time.Date(2026, 10, 29, 16, 5, 0, 0, time.UTC), ctrA1}
	api.watches = []func(w http.ResponseWriter){
		func(w http.ResponseWriter) { fmt.Fprint(w, event("MODIFIED", restarted)) },
		func(w http.ResponseWriter) {
			fmt.Fprint(w, `{"type":"ERROR","object":{"kind":"Status","code":410,"reason":"Expired","message":"too old resource version"}}`+"\n")
			api.list = []Pod{restarted}
			api.listRV = "20"
		},
	}
	srv := httptest.NewServer(api)
	defer srv.Close()
	tokFile := t.TempDir() + "/token"
	writeFile(t, tokFile, "tok\n")
	c, err := New(Config{Server: srv.URL, TokenFile: tokFile, Transport: http.DefaultTransport})
	if err != nil {
		t.Fatal(err)
	}
	inv := NewInventory()
	var mu sync.Mutex
	var revs []contract.InventoryRevision
	var gaps []string
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &Watcher{Client: c, Node: "w1", Inv: inv, Backoff: 10 * time.Millisecond,
		OnRevision: func(r contract.InventoryRevision) { mu.Lock(); revs = append(revs, r); mu.Unlock() },
		OnGap:      func(reason string, _, _ time.Time, _ string) { mu.Lock(); gaps = append(gaps, reason); mu.Unlock() }}
	go w.Run(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		done := len(gaps) > 0 && api.lists >= 2 && len(revs) >= 5
		mu.Unlock()
		if done || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	mu.Lock()
	defer mu.Unlock()
	if len(gaps) != 1 || gaps[0] != contract.GapWatchRelist {
		t.Fatalf("gaps %v", gaps)
	}
	// Both container instances of pod A resolve to pod A, with their own
	// restart counts; the old instance still resolves after the restart.
	old, cur := inv.Resolve(ctrA1, ""), inv.Resolve(ctrA2, "")
	if old == nil || cur == nil || old.PodUID != podA || cur.PodUID != podA || old.RestartCount != 0 || cur.RestartCount != 1 {
		t.Fatalf("instances %+v %+v", old, cur)
	}
	// Pod B's deletion was missed; the relist marks it gone and still
	// resolves its container for late records.
	if pb := inv.Pod(podB); pb == nil || pb.DeletedAt == nil {
		t.Fatalf("pod b %+v", pb)
	}
	if b := inv.Resolve("", strings.TrimPrefix(ctrB1, "containerd://")[:PrefixLen]); b == nil || b.PodUID != podB {
		t.Fatalf("prefix resolution %+v", b)
	}
	sawDelete := false
	for _, r := range revs {
		if r.UID == podB && r.Change == contract.ChangeDelete {
			sawDelete = true
		}
	}
	if !sawDelete {
		t.Fatal("the missed deletion produced no revision")
	}
	id, ks, err := c.ClusterIncarnation(context.Background())
	if err == nil || id != "" || ks != "" {
		t.Fatal("a cluster incarnation without a verified CA fingerprint was produced")
	}
}

func TestAmbiguousPrefixResolvesToNothing(t *testing.T) {
	inv := NewInventory()
	same := "containerd://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	at := time.Now()
	inv.Apply(PodEvent{Type: "ADDED", Pod: pod(podA, "a", "1", running(same+"111111111111111111111111111111111", 0))}, at)
	inv.Apply(PodEvent{Type: "ADDED", Pod: pod(podB, "b", "2", running(same+"222222222222222222222222222222222", 0))}, at)
	if inv.Resolve("", strings.Repeat("a", PrefixLen)) != nil {
		t.Fatal("an ambiguous prefix resolved")
	}
}

func TestDeletedPodsExpireAfterRetention(t *testing.T) {
	inv := NewInventory()
	inv.Retain = time.Minute
	at := time.Now()
	inv.Apply(PodEvent{Type: "ADDED", Pod: pod(podA, "a", "1", running(ctrA1, 0))}, at)
	inv.Apply(PodEvent{Type: "DELETED", Pod: pod(podA, "a", "2", running(ctrA1, 0))}, at)
	if inv.Resolve(ctrA1, "") == nil {
		t.Fatal("a just-deleted pod's container must still resolve")
	}
	inv.Apply(PodEvent{Type: "ADDED", Pod: pod(podB, "b", "3", running(ctrB1, 0))}, at.Add(2*time.Minute))
	if inv.Resolve(ctrA1, "") != nil || inv.Pod(podA) != nil {
		t.Fatal("history beyond the retention was kept")
	}
}

func writeFile(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Found live (KS-19): agents that started before kube-proxy had programmed
// the API service waited ~2.5 min for their first request to fail. The
// default transport bounds the handshake and the response headers, and
// ordinary requests are bounded as a whole.
func TestDefaultTransportBoundsUnansweredRequests(t *testing.T) {
	defer func(h, r, q time.Duration) { handshakeTimeout, headerTimeout, requestTimeout = h, r, q }(handshakeTimeout, headerTimeout, requestTimeout)
	handshakeTimeout, headerTimeout, requestTimeout = 300*time.Millisecond, 300*time.Millisecond, 2*time.Second

	// A server that never answers its requests.
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	writeFile(t, caFile, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	bounded := func(server string) error {
		t.Helper()
		c, err := New(Config{Server: server, CAFile: caFile})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		err = c.Get(context.Background(), "/api/v1/nodes/w1", &struct{}{})
		if time.Since(start) > 3*time.Second {
			t.Fatalf("%s: unbounded (%v)", server, time.Since(start))
		}
		return err
	}
	if err := bounded(srv.URL); err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("no response headers: %v", err)
	}
	// A listener that accepts connections and never answers the handshake.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	if err := bounded("https://" + ln.Addr().String()); err == nil || !strings.Contains(err.Error(), "handshake timeout") {
		t.Fatalf("no handshake: %v", err)
	}
}
