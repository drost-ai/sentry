package q01bench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func ackFixture() contract.RecordReceipt {
	return contract.RecordReceipt{EvidenceID: contract.EvidenceIdentity{Installation: "test", Target: "web", Producer: "gateway", Epoch: "ackepoch00000000aaaa", Sequence: 1}.EvidenceID(), JournalSeq: 7, LocalDurableAt: time.Now()}
}
func TestAcknowledgmentWaitsForConsumedResponse(t *testing.T) {
	r := ackFixture()
	raw, _ := json.Marshal(r)
	a := &ackObserver{}
	at := time.Now()
	b := &ackBody{ReadCloser: io.NopCloser(bytes.NewReader(raw)), observer: a, path: "/v1/producer/records", now: func() time.Time { return at }}
	prefix := make([]byte, len(raw)-1)
	if _, err := io.ReadFull(b, prefix); err != nil {
		t.Fatal(err)
	}
	if _, found := a.lookup(r.EvidenceID); found {
		t.Fatal("ack recorded before response EOF")
	}
	tail, err := io.ReadAll(b)
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	if !bytes.Equal(append(prefix, tail...), raw) {
		t.Fatal("observer changed response")
	}
	got, found := a.lookup(r.EvidenceID)
	if !found || got.At != at || got.Sequence != 7 {
		t.Fatalf("ack %+v found%v", got, found)
	}
	a.record("/v1/producer/records", raw, at.Add(time.Second))
	got, _ = a.lookup(r.EvidenceID)
	if got.At != at {
		t.Fatal("duplicate moved first acknowledgment")
	}
	r.JournalSeq++
	raw, _ = json.Marshal(r)
	a.record("/v1/producer/records", raw, at.Add(time.Second))
	if a.stats()["errors"].(uint64) != 1 {
		t.Fatal("contradictory receipt ignored")
	}
}
func TestAcknowledgmentRefusesIncompleteOrOversizedResponses(t *testing.T) {
	for _, which := range []string{"closed", "invalid", "oversized"} {
		t.Run(which, func(t *testing.T) {
			a := &ackObserver{}
			body := "{}"
			if which == "oversized" {
				body = strings.Repeat(" ", maxAckBody+1)
			}
			b := &ackBody{ReadCloser: io.NopCloser(strings.NewReader(body)), observer: a, path: "/v1/producer/records", now: time.Now}
			if which != "closed" {
				if _, err := io.Copy(io.Discard, b); err != nil {
					t.Fatal(err)
				}
			}
			b.Close()
			if len(a.records) != 0 || a.stats()["errors"].(uint64) == 0 {
				t.Fatal("unverified response counted")
			}
		})
	}
}

func TestAcknowledgmentIncludesPrecommitWork(t *testing.T) {
	a := &ackObserver{}
	base := &http.Transport{Proxy: nil}
	defer base.CloseIdleConnections()
	const delay = 250 * time.Millisecond
	env := testenv.Start(t, testenv.Options{PlatformTransport: ackTransport{base: base, observer: a}, SetupPlatform: func(p *platform.Platform) {
		p.Ingest.AddExtender(func(_ *store.Tx, rec *contract.ProducerRecord, _ string, _ contract.TargetConfig, _ *contract.Observation) error {
			if rec.HTTP != nil {
				time.Sleep(delay)
			}
			return nil
		})
	}})
	client := http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Get(env.GatewayURL() + "/ack-timing")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	id := env.WaitTransactions(1, 5*time.Second)[0]
	var ack observedAck
	env.WaitFor("producer receipt", 5*time.Second, func() bool { var ok bool; ack, ok = a.lookup(id); return ok })
	obs, found, err := env.Store().Observation(id)
	if err != nil || !found || obs.Durability.LocalDurable == nil {
		t.Fatalf("observation %+v: %v", obs, err)
	}
	if gap := ack.At.Sub(*obs.Durability.LocalDurable); gap < delay {
		t.Fatalf("ack omitted precommit delay: %s", gap)
	}
	rec, _, err := env.Store().RawRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{acks: a, httpEv: map[string]*httpEvidence{rec.HTTP.RequestID: {Final: &completion{Key: id, Seq: obs.JournalSeq, Observed: obs.ObservedAt, Done: *obs.Durability.LocalDurable}}}}
	stats := b.acknowledgmentStats([]offer{{Kind: kindHTTP, Key: rec.HTTP.RequestID, At: obs.ObservedAt}}, window{Start: obs.ObservedAt.Add(-time.Second), End: ack.At.Add(time.Second), DrainSeq: obs.JournalSeq})
	measured := stats[kindHTTP].(ackTally)
	if !stats["complete"].(bool) || measured.Latency["p95"] < float64(delay/time.Millisecond) {
		t.Fatalf("false timing pass: %+v", stats)
	}
	t.Logf("stored transaction %.1fms, consumed durable receipt %.1fms", float64(obs.Durability.LocalDurable.Sub(obs.ObservedAt))/float64(time.Millisecond), measured.Latency["p95"])
}

func TestAcknowledgmentAccountingRequiresExactEvidenceAndMonotonicClock(t *testing.T) {
	now := time.Now()
	a := &ackObserver{}
	b := &bench{acks: a, seenID: map[string]int{"sensor": 1}, httpEv: map[string]*httpEvidence{}}
	w := window{Start: now.Add(-time.Second), End: now.Add(time.Second), DrainSeq: 10}
	for _, x := range []struct {
		ack              time.Time
		missing, invalid int
	}{{time.Time{}, 1, 0}, {now.Add(-time.Millisecond), 0, 1}, {now.Add(100 * time.Millisecond), 0, 0}} {
		s := b.acknowledgmentStats([]offer{{Kind: kindSensor, Key: "sensor", At: now, Ack: x.ack}}, w)
		got := s[kindSensor].(ackTally)
		if got.Missing != x.missing || got.Invalid != x.invalid || got.Complete != (x.missing+x.invalid == 0) {
			t.Fatalf("%+v", got)
		}
	}
	b.seenID["sensor"] = 0
	s := b.acknowledgmentStats([]offer{{Kind: kindSensor, Key: "sensor", At: now, Ack: now}}, w)
	if s["complete"].(bool) {
		t.Fatal("receipt without committed journal identity counted")
	}
}

func TestEscalationBoundUsesCommittedVisibility(t *testing.T) {
	now := time.Now()
	b := &bench{acks: &ackObserver{}, escalated: []completion{{Kind: kindEscalation, Key: "probe", Seq: 3, Observed: now, Done: now, VisibleAt: now.Add(300 * time.Millisecond)}}}
	w := window{Start: now.Add(-time.Second), End: now.Add(time.Second), DrainSeq: 3}
	offers := []offer{{Kind: kindEscalation, Key: "probe", At: now}}
	stats := b.acknowledgmentStats(offers, w)
	got := stats[kindEscalation].(ackTally)
	if !got.Complete || got.Latency["p95"] != 300 {
		t.Fatalf("stored timestamp substituted for visibility: %+v", got)
	}
	b.escalated[0].VisibleAt = time.Time{}
	if b.acknowledgmentStats(offers, w)["complete"].(bool) {
		t.Fatal("missing visibility timestamp accepted")
	}
}
func TestAccountingPollIsExplicitAndBounded(t *testing.T) {
	t.Setenv("SENTRY_Q01_STREAM_ACCOUNTING", "1")
	for _, raw := range []string{"0", "99", "5001", "999999999999999999999"} {
		t.Setenv("SENTRY_Q01_ACCOUNT_POLL_MS", raw)
		if _, err := loadConfig(); err == nil {
			t.Fatalf("accepted interval %s", raw)
		}
	}
	t.Setenv("SENTRY_Q01_ACCOUNT_POLL_MS", "250")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{cfg: cfg}
	if b.accountingInterval() != 250*time.Millisecond {
		t.Fatal("interval not applied")
	}
	t.Setenv("SENTRY_Q01_STREAM_ACCOUNTING", "0")
	if _, err := loadConfig(); err == nil {
		t.Fatal("ignored explicit interval without streaming")
	}
}
