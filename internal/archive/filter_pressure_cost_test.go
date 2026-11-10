//go:build sentry_filter_cost_probe

package archive_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

type filterPressureResult struct {
	Pair, Factor, SensorRecords, HTTPExchanges int
	BackgroundActualRecords                    int
	SyntheticPaddingKeys, FilterBytes          uint64
	WallNS, WriterNS                           int64
	Commits, Reads, Writes, AllocatedBytes     uint64
	RoutingBefore, RoutingAfter                store.GroupKeyRoutingStats
	Writer                                     writerdiag.Snapshot
	SemanticSHA256                             string
	Floors                                     [2]uint64
	Scope                                      string
}

func TestAgedFilterWholeWorkCostProbe(t *testing.T) {
	if os.Getenv("SENTRY_E10_FILTER_COST") != "1" {
		t.Skip("explicit test-only conservative filter pressure cost probe")
	}
	if os.Getenv("SENTRY_TEST_CATALOG") != "postgresql" {
		t.Fatal("real PostgreSQL required")
	}
	pairs := 6
	if raw := os.Getenv("SENTRY_E10_FILTER_COST_PAIRS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 6 {
			t.Fatal("bad pairs")
		}
		pairs = n
	}
	var fixture struct {
		Descriptors []struct {
			Members  uint64 `json:"members"`
			Eligible bool   `json:"prepare_eligible_from_logical_descriptor"`
		} `json:"descriptors"`
	}
	raw, err := os.ReadFile("../store/testdata/aged_key_filter_counts.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	var padding []uint64
	for _, d := range fixture.Descriptors {
		if d.Eligible {
			padding = append(padding, d.Members)
		}
	}
	if len(padding) != 156 {
		t.Fatal("wrong observed cardinality population")
	}
	var results []filterPressureResult
	for pair := 0; pair < pairs; pair++ {
		order := []int{16, 8}
		if pair%2 == 1 {
			order = []int{8, 16}
		}
		for _, factor := range order {
			t.Run(fmt.Sprintf("pair%d-factor%d", pair+1, factor), func(t *testing.T) {
				var traces []archive.SegmentTrace
				e := mixedCostEnv(t, &traces)
				cfg := *e.st.GroupRetention()
				cfg.Slots = 512
				cfg.MaxRecords = 1
				cfg.CustodyMode = store.SealedGroupCustodyV1
				cfg.ArchiveClass = e.ar.Config().Class
				cfg.CustodyOverdueNanos = int64(e.ar.Config().OverdueAfter)
				if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
					t.Fatal(err)
				}
				bindings := mixedCostRegister(t, e)
				bgEpoch := "filterstressbg001"
				if _, err := e.st.RegisterEpoch(bindings[0], bgEpoch); err != nil {
					t.Fatal(err)
				}
				var backgroundIDs []string
				for seq := 1; seq <= len(padding); seq++ {
					rec := mixedCostSensor(bindings[0].Target, 0, seq, e.now())
					rec.Identity.Epoch = bgEpoch
					got, err := e.st.CommitSensorRecords(bindings[0], []*contract.SensorRecord{rec}, []store.SensorHook{e.ar.ExtendSensor})
					if err != nil || len(got) != 1 || got[0].Err != nil {
						t.Fatal("seed actual background", err, got)
					}
					backgroundIDs = append(backgroundIDs, rec.Identity.EvidenceID())
				}
				e.advance(11 * time.Second)
				for i := 0; i < 8; i++ {
					if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
						t.Fatal(err)
					}
				}
				var groups []string
				if err := e.st.View(func(tx *store.Tx) error {
					for _, id := range backgroundIDs {
						g, err := tx.EvidenceGroupFor(id)
						if err != nil {
							return err
						}
						if g == nil || !g.Closed || g.SealedAt == nil || g.Count != 1 {
							return store.ErrIntegrity
						}
						groups = append(groups, g.ID)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if _, err := e.st.Settle(bindings[0], contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: bgEpoch, SettledThrough: uint64(len(padding)), IdempotencyKey: "background-real-prefix", RestoreIncarnation: e.st.Incarnation()}); err != nil {
					t.Fatal(err)
				}
				cfg.MaxRecords = 100000
				if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
					t.Fatal(err)
				}
				filterBytes, err := e.st.InstallConservativeFilterPressureForTest(ctx, groups, padding, factor)
				if err != nil {
					t.Fatal(err)
				}
				r := filterPressureResult{Pair: pair + 1, Factor: factor, BackgroundActualRecords: len(backgroundIDs), FilterBytes: filterBytes, Scope: "real PostgreSQL whole ingest+settlement under synthetic conservative filter pressure;156real background records plus padded superset bits, NOT3.25m stored payloads or aged/capacity qualification. No archive/detection/retention workers. Full4096B request+response HTTP uses gateway-style batched inline composition. All input preparation/encryption/staging and settlement paid; final raw verification uses bounded32-record public envelope batches outside timed work; every record and both HTTP bodies verified. Cold cache at start; real batches outermost."}
				for _, n := range padding {
					r.SyntheticPaddingKeys += n
				}
				r.RoutingBefore = e.st.GroupKeyRoutingStatistics()
				c0, rd0, w0, held0 := e.st.Commits(), e.st.BackendReads(), e.st.BackendWrites(), e.st.WriterTime()
				var mem0, mem1 runtime.MemStats
				runtime.ReadMemStats(&mem0)
				writerdiag.Enable(true)
				writerdiag.Reset()
				start := time.Now()
				var sensorIDs, httpIDs []string
				for round := 0; round < 16; round++ {
					for p, b := range bindings {
						var recs []*contract.SensorRecord
						for offset := 1; offset <= 384; offset++ {
							rec := mixedCostSensor(b.Target, p, round*384+offset, e.now())
							if err := rec.Validate(); err != nil {
								t.Fatal(err)
							}
							recs = append(recs, rec)
							sensorIDs = append(sensorIDs, rec.Identity.EvidenceID())
						}
						got, err := e.st.CommitSensorRecords(b, recs, []store.SensorHook{e.ar.ExtendSensor})
						if err != nil || len(got) != len(recs) {
							t.Fatal(err)
						}
						for i, v := range got {
							if v.Err != nil || v.Receipt.EvidenceID != recs[i].Identity.EvidenceID() || v.Receipt.Archive != contract.ArchivePending {
								t.Fatal("real receipt mismatch", v)
							}
						}
						through := uint64((round + 1) * 384)
						if _, err := e.st.Settle(b, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: "pipelineprobe0001", SettledThrough: through, IdempotencyKey: fmt.Sprintf("round-%d-source-%d", round, p), RestoreIncarnation: e.st.Incarnation()}); err != nil {
							t.Fatal(err)
						}
						wantHTTP := (len(sensorIDs) + 6) / 7
						httpIDs = append(httpIDs, filterPressureHTTPInline(t, e, wantHTTP-len(httpIDs))...)
					}
					t.Logf("progress pair=%d factor=%d round=%d sensors=%d http=%d elapsed=%s", pair+1, factor, round+1, len(sensorIDs), len(httpIDs), time.Since(start))
				}
				r.WallNS = int64(time.Since(start))
				r.WriterNS = int64(e.st.WriterTime() - held0)
				r.Commits = e.st.Commits() - c0
				r.Reads = e.st.BackendReads() - rd0
				r.Writes = e.st.BackendWrites() - w0
				runtime.ReadMemStats(&mem1)
				r.AllocatedBytes = mem1.TotalAlloc - mem0.TotalAlloc
				r.Writer = writerdiag.Take()
				writerdiag.Enable(false)
				r.RoutingAfter = e.st.GroupKeyRoutingStatistics()
				r.SensorRecords = len(sensorIDs)
				r.HTTPExchanges = len(httpIDs)
				h := sha256.New()
				for offset := 0; offset < len(sensorIDs); offset += 32 {
					chunk := sensorIDs[offset:min(offset+32, len(sensorIDs))]
					values, err := e.st.RecordEnvelopeBatch(chunk)
					if err != nil {
						t.Fatal(err)
					}
					for _, id := range chunk {
						value, found := values[id]
						if !found || value.Err != nil {
							t.Fatal("raw sensor batch missing", id, value.Err)
						}
						var rec contract.SensorRecord
						if err := json.Unmarshal(value.Bytes, &rec); err != nil {
							t.Fatal(err)
						}
						if err := rec.Validate(); err != nil || rec.Identity.EvidenceID() != id {
							t.Fatal("raw sensor identity/completeness", err)
						}
						raw, err := json.Marshal(rec)
						if err != nil {
							t.Fatal(err)
						}
						h.Write(raw)
					}
				}

				for _, id := range httpIDs {
					h.Write([]byte(id))
					for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody} {
						body, err := e.st.OpenBody(id, part)
						if err != nil {
							t.Fatal(err)
						}
						raw, readErr := io.ReadAll(body)
						closeErr := body.Close()
						if readErr != nil || closeErr != nil || len(raw) != 4096 {
							t.Fatal("full HTTP body verification failed", readErr, closeErr, len(raw))
						}
						h.Write(raw)
					}
				}
				if err := e.st.View(func(tx *store.Tx) error {
					for p, b := range bindings {
						n, err := tx.ReplayFloor(contract.EvidenceIdentity{Installation: inst, Target: b.Target, Producer: b.Producer, Epoch: "pipelineprobe0001"})
						if err != nil {
							return err
						}
						r.Floors[p] = n
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if r.SensorRecords != 12288 || r.HTTPExchanges != 1756 || r.Floors != [2]uint64{6144, 6144} {
					t.Fatal("input/floor population changed", r.SensorRecords, r.HTTPExchanges, r.Floors)
				}
				r.SemanticSHA256 = hex.EncodeToString(h.Sum(nil))
				results = append(results, r)
				raw, _ := json.Marshal(r)
				t.Log(string(raw))
			})
		}
	}
	for pair := 0; pair < len(results)/2; pair++ {
		a, b := results[pair*2], results[pair*2+1]
		if a.SemanticSHA256 != b.SemanticSHA256 || a.Floors != b.Floors {
			t.Fatal("paired full-input/body/floor semantics differ", pair+1)
		}
	}
}

func filterPressureHTTPInline(t *testing.T, e *env, n int) []string {
	t.Helper()
	var ids []string
	var records []*contract.ProducerRecord
	var blobs []store.InlineBlob
	var owners []int
	for i := 0; i < n; i++ {
		e.seq++
		at := e.now()
		requestBody := bytes.Repeat([]byte("q"), 4096)
		responseBody := bytes.Repeat([]byte("s"), 4096)
		bodyFor := func(part string) []byte {
			if part == contract.PartRequestBody {
				return requestBody
			}
			return responseBody
		}
		acct := func(part string) contract.BodyAccounting {
			return contract.BodyAccounting{Declared: 4096, Received: 4096, Forwarded: 4096, Retained: 4096, Complete: true, Termination: contract.TermEOF, SHA256: digest(bodyFor(part)), Part: part}
		}
		rec := &contract.ProducerRecord{Format: contract.FormatProducerRecord, Identity: contract.EvidenceIdentity{Installation: inst, Target: e.binding.Target, Producer: e.binding.Producer, Epoch: e.epoch, Sequence: e.seq}, Kind: contract.KindHTTPTransaction, CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred, Digest: strings.Repeat("0", 64)}, ObservedAt: at, CompletedAt: at, SealedAt: at, Completeness: contract.Completeness{Status: contract.CompletenessComplete}, HTTP: &contract.HTTPTransaction{Connection: contract.Connection{PeerIP: "192.0.2.7"}, ClientIdentity: contract.ClientIdentity{Method: "direct", TrustRule: "direct-edge-v1", IP: "192.0.2.7"}, Request: contract.HTTPRequest{Method: "POST", Scheme: "http", RequestURI: fmt.Sprintf("/mixed/%d", i), Headers: map[string][]string{}, Body: acct(contract.PartRequestBody)}, Response: contract.HTTPResponse{Status: 200, Origin: contract.OriginUpstream, Headers: map[string][]string{}, Body: acct(contract.PartResponseBody)}, Decision: contract.PolicyDecision{Disposition: contract.DispositionForwarded, Canonicalization: contract.CanonicalizationVersion}}}
		for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody} {
			body := bodyFor(part)
			rec.Blobs = append(rec.Blobs, contract.BlobRef{Part: part, SHA256: digest(body), Size: 4096})
			blobs = append(blobs, store.InlineBlob{Epoch: e.epoch, Seq: e.seq, Part: part, SHA256: digest(body), Data: body})
			owners = append(owners, i)
		}
		if err := rec.Validate(); err != nil {
			t.Fatal(err)
		}
		records = append(records, rec)
		ids = append(ids, rec.Identity.EvidenceID())
	}
	if len(records) == 0 {
		return nil
	}
	got, err := e.st.CommitRecordsWithInline(e.binding, records, blobs, owners, e.ing.Project)
	if err != nil || len(got) != len(records) {
		t.Fatal("inline HTTP batch", err)
	}
	for i, v := range got {
		if v.Err != nil || v.Receipt.EvidenceID != ids[i] || v.Receipt.Archive != contract.ArchivePending {
			t.Fatal("inline HTTP receipt", v)
		}
	}
	return ids
}
