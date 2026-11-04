package ingest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/ingest"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
	"github.com/drost-ai/sentry/internal/testenv"
)

func noopProjection(*store.Tx, *contract.ProducerRecord, string, contract.TargetConfig, *contract.Observation) error {
	return nil
}

// Pause after pure feature preparation. A concurrent operator update must
// complete and the ensuing commit must project the NEW disclosure policy.
func TestPreparationLeavesWriterFreeAndUsesCurrentTarget(t *testing.T) {
	for _, batch := range []bool{false, true} {
		t.Run(fmt.Sprint(batch), func(t *testing.T) {
			arrived, resume := make(chan struct{}), make(chan struct{})
			var once sync.Once
			var foreignPrepared atomic.Bool
			env := testenv.Start(t, testenv.Options{NoGateway: true, SetupPlatform: func(p *platform.Platform) {
				p.Ingest.AddPreparedExtender(noopProjection, func(_ *store.Store, records []*contract.ProducerRecord) []ingest.Extender {
					for _, rec := range records {
						if rec.Identity.Target != testenv.Target {
							foreignPrepared.Store(true)
							return nil
						}
					}
					once.Do(func() { close(arrived); <-resume })
					out := make([]ingest.Extender, len(records))
					for i := range out {
						out[i] = noopProjection
					}
					return out
				})
			}})
			var release sync.Once
			defer release.Do(func() { close(resume) })
			ctx := context.Background()
			prod := env.Client("gw-1-producer")
			const epoch = "prepareepoch0000aaaa"
			if _, err := prod.RegisterEpoch(ctx, epoch); err != nil {
				t.Fatal(err)
			}
			body := []byte("q=' OR 1=1 -- " + strings.Repeat("payload ", 512))
			rec := v1Record(epoch, 1, "/prepared", body)
			rec.HTTP.Request.Headers["X-Watched"] = []string{"PRIVATE TEST VALUE"}
			foreign := rec
			foreign.Identity.Target = "foreign-target"
			_, foreignErr := prod.CommitRecord(ctx, &foreign)
			if apiclient.Code(foreignErr) != contract.ErrTargetOutOfScope || foreignPrepared.Load() {
				t.Fatalf("foreign preparation: %v read=%v", foreignErr, foreignPrepared.Load())
			}
			if _, err := prod.UploadBlob(ctx, epoch, 1, contract.PartRequestBody, digest(body), int64(len(body)), bytes.NewReader(body)); err != nil {
				t.Fatal(err)
			}
			configure := func(safe bool) error {
				return env.Store().Update(func(tx *store.Tx) error {
					cfg, err := targets.Get(tx, testenv.Target)
					if err != nil {
						return err
					}
					cfg.SafeValueHeaders = nil
					if safe {
						cfg.SafeValueHeaders = []string{"x-watched"}
					}
					cfg.Routes = []contract.RouteDef{{ID: fmt.Sprintf("route-%v", safe), Op: "exact", Path: "/prepared"}}
					_, err = targets.Put(tx, contract.Principal{PrincipalID: "test-admin"}, cfg)
					return err
				})
			}
			if err := configure(true); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				if batch {
					data, err := json.Marshal(map[string]any{"format": contract.FormatProducerBatch, "records": []contract.ProducerRecord{rec}})
					if err != nil {
						done <- err
						return
					}
					rep, err := prod.CommitRecordBatch(ctx, data)
					if err == nil && (len(rep.Results) != 1 || rep.Results[0].Status != contract.BatchCommitted) {
						err = fmt.Errorf("batch %+v", rep)
					}
					done <- err
				} else {
					_, err := prod.CommitRecord(ctx, &rec)
					done <- err
				}
			}()
			select {
			case <-arrived:
			case <-time.After(5 * time.Second):
				t.Fatal("preparation was not called")
			}
			changed := make(chan error, 1)
			go func() { changed <- configure(false) }()
			select {
			case err := <-changed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("preparation held the writer")
			}
			release.Do(func() { close(resume) })
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			var f contract.RequestFeatures
			if err := env.Store().View(func(tx *store.Tx) error {
				var found bool
				var err error
				f, found, err = features.Get(tx, rec.Identity.EvidenceID())
				if !found && err == nil {
					return errors.New("features absent")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(f.Path.RouteIDs, []string{"route-false"}) {
				t.Fatalf("stale routes: %v", f.Path.RouteIDs)
			}
			for _, h := range f.Headers {
				if h.Name == "x-watched" && h.Value != "" {
					t.Fatal("prepared projection leaked a now-disallowed header")
				}
			}
			if !f.Body.SQLMeta || len(f.Body.Fragments) == 0 {
				t.Fatal("body analysis omitted")
			}
			replay, err := prod.CommitRecord(ctx, &rec)
			if err != nil || !replay.Duplicate {
				t.Fatalf("replay %+v: %v", replay, err)
			}
		})
	}
}

// A speculative analysis of another prefix must never publish its traits.
// The prefix can change legitimately when more stream segments arrive.
func TestPreparedBodyRechecksBytesAndPublishesOnlyOnCommit(t *testing.T) {
	env := testenv.Start(t, testenv.Options{NoGateway: true})
	st := env.Store()
	binding := store.ProducerBinding{Target: testenv.Target, Producer: testenv.Producer}
	const epoch = "prepareepoch0000bbbb"
	if _, err := st.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	benign := []byte(strings.Repeat("a", 4096))
	actual := []byte("q=' OR 1=1 -- " + strings.Repeat("b", 4096))
	a, b := v1Record(epoch, 1, "/prepared", benign), v1Record(epoch, 2, "/prepared", actual)
	for _, x := range []struct {
		r    contract.ProducerRecord
		body []byte
	}{{a, benign}, {b, actual}} {
		if _, err := st.StageBlob(binding, epoch, x.r.Identity.Sequence, contract.PartRequestBody, digest(x.body), bytes.NewReader(x.body)); err != nil {
			t.Fatal(err)
		}
	}
	prepared := features.Prepare(st, &a)
	id := b.Identity.EvidenceID()
	abort := errors.New("abort after projection")
	project := func(tx *store.Tx, rec *contract.ProducerRecord, id string) (contract.Observation, error) {
		cfg, err := targets.Get(tx, rec.Identity.Target)
		if err != nil {
			return contract.Observation{}, err
		}
		obs := contract.Observation{HTTP: &contract.HTTPSummary{}}
		err = prepared(tx, rec, id, cfg, &obs)
		return obs, err
	}
	if _, err := st.CommitRecord(binding, &b, func(tx *store.Tx, rec *contract.ProducerRecord, id string) (contract.Observation, error) {
		obs, err := project(tx, rec, id)
		if err != nil {
			return obs, err
		}
		return obs, abort
	}); !errors.Is(err, abort) {
		t.Fatalf("abort: %v", err)
	}
	if err := st.View(func(tx *store.Tx) error {
		_, found, err := features.Get(tx, id)
		if found {
			t.Fatal("aborted features published")
		}
		h := features.Handle(st.Key(), testenv.Target, features.KindPath, "", "/prepared")
		_, found, err = features.Resolve(tx, testenv.Target, h)
		if found {
			t.Fatal("aborted handle published")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CommitRecord(binding, &b, project); err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(tx *store.Tx) error {
		got, found, err := features.Get(tx, id)
		if err != nil {
			return err
		}
		if !found || !got.Body.SQLMeta || len(got.Body.Fragments) == 0 {
			t.Fatal("stale body analysis accepted")
		}
		cfg, err := targets.Get(tx, testenv.Target)
		if err != nil {
			return err
		}
		want, err := features.Derive(tx, &b, id, cfg)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("prepared differs from ordinary projection\ngot %+v\nwant %+v", got, want)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Preparation failure is not the authority for commit outcomes. With no
	// staged body, the normal commit returns the original blob-not-staged error.
	c := v1Record(epoch, 3, "/missing", actual)
	missing := features.Prepare(st, &c)
	_, err := st.CommitRecord(binding, &c, func(tx *store.Tx, r *contract.ProducerRecord, id string) (contract.Observation, error) {
		obs := contract.Observation{}
		cfg, e := targets.Get(tx, r.Identity.Target)
		if e != nil {
			return obs, e
		}
		return obs, missing(tx, r, id, cfg, &obs)
	})
	var apiErr *contract.APIError
	if !errors.As(err, &apiErr) || apiErr.Details["reason"] != "blob_not_staged" {
		t.Fatalf("missing staged body: %v", err)
	}
}

func TestPreparedProjectionMatchesOrdinaryDerivation(t *testing.T) {
	env := testenv.Start(t, testenv.Options{NoGateway: true})
	prod := env.Client("gw-1-producer")
	ctx := context.Background()
	const epoch = "prepareepoch0000cccc"
	if _, err := prod.RegisterEpoch(ctx, epoch); err != nil {
		t.Fatal(err)
	}
	for i, x := range []struct{ body, contentType, encoding string }{
		{strings.Repeat("benign ", 10000), "application/octet-stream", ""},
		{"q=1%27+OR+1%3D1+--&cmd=echo%20hello;id&weird%00=abc", "application/x-www-form-urlencoded", ""},
		{"\xff\x00<script> ' OR 1=1 -- ;cmd ../a", "text/plain", ""},
		{"' OR 1=1 -- <script>", "application/octet-stream", "gzip"},
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			body := []byte(x.body)
			rec := v1Record(epoch, uint64(i+1), "/projection", body)
			rec.HTTP.Request.Headers = map[string][]string{"Content-Type": {x.contentType}, "Content-Encoding": {x.encoding}}
			if _, err := prod.UploadBlob(ctx, epoch, rec.Identity.Sequence, contract.PartRequestBody, digest(body), int64(len(body)), bytes.NewReader(body)); err != nil {
				t.Fatal(err)
			}
			if _, err := prod.CommitRecord(ctx, &rec); err != nil {
				t.Fatal(err)
			}
			if err := env.Store().Update(func(tx *store.Tx) error {
				got, found, err := features.Get(tx, rec.Identity.EvidenceID())
				if err != nil {
					return err
				}
				if !found {
					return errors.New("features absent")
				}
				cfg, err := targets.Get(tx, testenv.Target)
				if err != nil {
					return err
				}
				want, err := features.Derive(tx, &rec, rec.Identity.EvidenceID(), cfg)
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("prepared != ordinary: got %+v want %+v", got, want)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPreparedBatchesBoundConcurrencyAndCancelQueuedWork(t *testing.T) {
	entered := make(chan uint64, 4)
	resume := make(chan struct{})
	var release sync.Once
	env := testenv.Start(t, testenv.Options{NoGateway: true, SetupPlatform: func(p *platform.Platform) {
		p.Ingest.AddPreparedExtender(noopProjection, func(_ *store.Store, recs []*contract.ProducerRecord) []ingest.Extender {
			entered <- recs[0].Identity.Sequence
			<-resume
			return nil
		})
	}})
	defer release.Do(func() { close(resume) })
	ctx := context.Background()
	prod := env.Client("gw-1-producer")
	const epoch = "prepareepoch0000dddd"
	if _, err := prod.RegisterEpoch(ctx, epoch); err != nil {
		t.Fatal(err)
	}
	body := []byte("bounded preparation")
	records := make([]contract.ProducerRecord, 3)
	for i := range records {
		records[i] = v1Record(epoch, uint64(i+1), "/bounded", body)
		if _, err := prod.UploadBlob(ctx, epoch, uint64(i+1), contract.PartRequestBody, digest(body), int64(len(body)), bytes.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func(i int) { _, err := prod.CommitRecord(ctx, &records[i]); done <- err }(i)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("two batches did not enter")
		}
	}
	queued, cancel := context.WithCancel(ctx)
	defer cancel()
	third := make(chan error, 1)
	go func() { _, err := prod.CommitRecord(queued, &records[2]); third <- err }()
	select {
	case seq := <-entered:
		t.Fatalf("third prepared batch entered: %d", seq)
	case <-time.After(250 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-third:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("queued cancellation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued cancellation blocked")
	}
	release.Do(func() { close(resume) })
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	// Give the cancelled handler a round trip through the store, then inspect
	// authoritative state. It must not publish after its caller disappeared.
	if _, found, err := env.Store().Observation(records[2].Identity.EvidenceID()); err != nil || found {
		t.Fatalf("cancelled request published: found=%v err=%v", found, err)
	}
	if _, err := prod.CommitRecord(ctx, &records[2]); err != nil {
		t.Fatal(err)
	}
	if seq := <-entered; seq != 3 {
		t.Fatalf("unexpected prepared request %d", seq)
	}
}
