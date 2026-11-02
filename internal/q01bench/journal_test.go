package q01bench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// TestJournalReadStopsAtItsWatermarkAndDeadline: the post-phase read
// takes nothing past the drain's watermark, so an event committed after
// the drain cannot complete an item, and gives up at its deadline rather
// than reading on (KS-19 QR1-03).
func TestJournalReadStopsAtItsWatermarkAndDeadline(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	var reqs []string
	for i := 0; i < 3; i++ {
		resp, err := http.Post(env.GatewayURL()+"/api/exchange?marker=journal-read", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("q"), 512)))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		reqs = append(reqs, resp.Header.Get("Sentry-Request-Id"))
	}
	finals := map[string]uint64{}
	env.WaitFor("three final transaction events", 10*time.Second, func() bool {
		for _, ev := range env.Events(contract.EventObservationRecorded) {
			var d contract.ObservationEventData
			if json.Unmarshal(ev.Data, &d) == nil && d.Stage == contract.StageFinal {
				finals[d.RequestID] = ev.Sequence
			}
		}
		return len(finals) == 3
	})
	head := env.Store().JournalHead()
	mid := finals[reqs[1]]
	if mid == 0 || finals[reqs[2]] <= mid {
		t.Fatalf("final events %v of requests %v", finals, reqs)
	}

	b := &bench{t: t, env: env, obsByID: map[string]completion{}, httpByReq: map[string]completion{}, seenID: map[string]int{}}
	if err := b.readJournalTo(mid, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if b.scanned != mid || b.httpEv[reqs[1]].firstBy(mid) == nil || b.httpEv[reqs[2]] != nil {
		t.Fatalf("read to %d (watermark %d): evidence %+v", b.scanned, mid, b.httpEv)
	}
	if err := b.readJournalTo(head, time.Time{}); err != nil || b.scanned != head || b.httpEv[reqs[2]].Final == nil {
		t.Fatalf("read on to the head: %v, at %d of %d", err, b.scanned, head)
	}

	late := &bench{t: t, env: env, obsByID: map[string]completion{}, httpByReq: map[string]completion{}, seenID: map[string]int{}}
	if err := late.readJournalTo(head, time.Now().Add(-time.Second)); err == nil || late.scanned != 0 {
		t.Fatalf("a read past its deadline: %v, at %d", err, late.scanned)
	}
	if err := late.readJournalTo(head+1000, time.Time{}); err == nil {
		t.Fatal("a read to a watermark past the journal's end succeeded")
	}
}
