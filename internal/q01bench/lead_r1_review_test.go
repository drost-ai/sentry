package q01bench

import (
	"bytes"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestLeadHTTPAccountingSurvivesOrdinaryExpiry(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	at := time.Now()
	resp, err := http.Post(env.GatewayURL()+"/api/exchange?marker=lead-expiry", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("q"), 4096)))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	req := resp.Header.Get("Sentry-Request-Id")
	if req == "" {
		t.Fatal("no request ID")
	}
	var evidence string
	env.WaitFor("captured transaction", 10*time.Second, func() bool {
		tr, err := env.Store().Transaction(testenv.Target, req)
		if err != nil || tr == nil || tr.FinalEvidenceID == "" {
			return false
		}
		evidence = tr.FinalEvidenceID
		return true
	})
	if err := env.Store().Update(func(tx *store.Tx) error {
		if _, err := tx.ExpireRaw(evidence, "normal fixture expiry"); err != nil {
			return err
		}
		return tx.ExpireDerived(evidence, "normal fixture expiry")
	}); err != nil {
		t.Fatal(err)
	}
	b := &bench{t: t, env: env, obsByID: map[string]completion{}, httpByReq: map[string]completion{}, seenID: map[string]int{}}
	b.readJournal()
	if _, ok := b.obsByID[evidence]; !ok {
		t.Fatal("fixture lacks durable journal evidence")
	}
	cs := b.completions([]offer{{Kind: kindHTTP, Key: req, At: at}})
	for _, c := range cs {
		if c.Kind == kindHTTP && c.Key == req {
			return
		}
	}
	t.Fatalf("HTTP was captured and has durable journal evidence %s, but expired transaction lookup makes the harness classify it missing", evidence)
}
