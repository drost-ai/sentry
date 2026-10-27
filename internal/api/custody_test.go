package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/awsconf"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/testenv"
)

func custodyOf(t *testing.T, c caller, id string) contract.CustodyStatus {
	t.Helper()
	var st contract.CustodyStatus
	r := c.do("GET", "/v1/evidence/"+id+"/custody", nil)
	if r.Status != 200 {
		t.Fatalf("custody %d %s", r.Status, r.Body)
	}
	r.into(t, &st)
	return st
}

// rawRead reads a record the way any public client does: the audited
// envelope, then the audited body stream.
func rawRead(t *testing.T, c caller, id string) (contract.RawEvidence, []byte, reply) {
	t.Helper()
	var raw contract.RawEvidence
	r := c.do("POST", "/v1/evidence/"+id+"/access", contract.RawAccessRequest{Reason: "custody test"})
	if r.Status != 200 {
		return raw, nil, r
	}
	r.into(t, &raw)
	b := c.do("GET", "/v1/evidence/"+id+"/body/request_body", nil)
	if b.Status != 200 {
		return raw, nil, b
	}
	if b.Header.Get("Sentry-Content-SHA256") != raw.Record.Blobs[0].SHA256 {
		t.Fatal("body digest header differs from the record")
	}
	return raw, b.Body, b
}

func rawAudit(t *testing.T, env *testenv.Env, id string) []contract.AuditEntry {
	t.Helper()
	var out []contract.AuditEntry
	after := uint64(0)
	for {
		var page contract.AuditPage
		if err := env.AdminClient().Do(context.Background(), "GET", fmt.Sprintf("/v1/admin/audit?after=%d&limit=500", after), nil, &page); err != nil {
			t.Fatal(err)
		}
		for _, e := range page.Entries {
			if e.Operation == "evidence.raw_read" && e.Subject == id {
				out = append(out, e)
			}
		}
		if len(page.Entries) == 0 || page.Next == after {
			return out
		}
		after = page.Next
	}
}

func transitions(st contract.CustodyStatus) string {
	var out []string
	for _, h := range st.History {
		out = append(out, h.Transition)
	}
	return strings.Join(out, ",")
}

// E03-A22/A23 (SC-08): one evidence ID returns the same verified record
// and bytes before upload and after local eviction; an archive outage, a
// missing archived version and a cross-scope read are distinct public
// answers; every raw read and failure is audited with its source.
func TestPublicRetrievalAcrossCustody(t *testing.T) {
	env, reader, _ := setup(t, testenv.Options{Archive: "s3", ArchiveTune: func(a *platform.ArchiveConfig) {
		a.SegmentMaxAgeSeconds, a.EvictLocalAfterSeconds = 1, 1
	}})
	fx := env.ObjectStore
	// The archive cannot write: the record stays pending.
	fx.Fault("PutObject", "fail", 1000000, 503, "SlowDown")
	traffic(t, env, "POST /upload")
	id := env.WaitObservations(1, 10*time.Second)[0]
	st := custodyOf(t, reader, id)
	if st.Archive.State != contract.ArchivePending || st.Availability.State != contract.AvailabilityAvailable ||
		strings.Join(st.Availability.Sources, ",") != "local" || !st.Availability.LocalCopy || st.Durability.State != contract.DurabilityLocalDurable ||
		st.Capture.Status != contract.CompletenessComplete || st.Identity.EvidenceID() != id || st.Domain == "" {
		t.Fatalf("custody before upload %+v", st)
	}
	before, body, r := rawRead(t, reader, id)
	if r.Status != 200 || string(body) != "payload-POST /upload" || before.Durability.Archive != contract.ArchivePending {
		t.Fatalf("read before upload: %d %s", r.Status, r.Body)
	}
	// The archive recovers; the record commits and its local bytes are
	// evicted.
	fx.ClearFaults()
	env.WaitFor("archive commit and local eviction", 60*time.Second, func() bool {
		st = custodyOf(t, reader, id)
		return st.Archive.State == contract.ArchiveCommitted && !st.Availability.LocalCopy
	})
	if strings.Join(st.Availability.Sources, ",") != "archive" || st.Availability.LocalEvictedAt == nil || st.Archive.VersionID == "" || st.Archive.SegmentID == "" ||
		transitions(st) != "queued,committed" {
		t.Fatalf("custody after eviction %+v", st)
	}
	after, body2, r := rawRead(t, reader, id)
	recBefore, _ := json.Marshal(before.Record)
	recAfter, _ := json.Marshal(after.Record)
	if r.Status != 200 || !bytes.Equal(body2, body) || !bytes.Equal(recBefore, recAfter) || after.EvidenceID != id || after.Durability.Archive != contract.ArchiveCommitted {
		t.Fatalf("read after eviction: %d %s", r.Status, r.Body)
	}
	// Archive outage with no local copy: 503 archive_unavailable, audited.
	fx.Fault("GetObject", "fail", 1000000, 503, "SlowDown")
	if _, _, r := rawRead(t, reader, id); r.Status != 503 || r.code() != contract.ErrArchiveUnavailable {
		t.Fatalf("read during outage: %d %s", r.Status, r.Body)
	}
	fx.ClearFaults()
	if st := custodyOf(t, reader, id); st.Archive.State != contract.ArchiveCommitted {
		t.Fatalf("an outage changed custody: %+v", st.History)
	}
	// Cross-scope and wrong-role reads disclose nothing.
	other := otherTargetEvidence(t, env)
	if r := reader.do("GET", "/v1/evidence/"+other+"/custody", nil); r.Status != 404 || r.code() != contract.ErrNotFound {
		t.Fatalf("cross-target custody: %d %s", r.Status, r.Body)
	}
	if _, _, r := rawRead(t, reader, other); r.Status != 404 {
		t.Fatalf("cross-target raw read: %d", r.Status)
	}
	for _, name := range []string{"gw-1-producer", "gw-1-executor"} {
		c := caller{t, env.PlatformURL(), env.Tokens[name]}
		if r := c.do("GET", "/v1/evidence/"+id+"/custody", nil); r.Status != 403 {
			t.Fatalf("%s custody read: %d", name, r.Status)
		}
		if _, _, r := rawRead(t, c, id); r.Status != 403 {
			t.Fatalf("%s raw read: %d", name, r.Status)
		}
	}
	// The exact archived version disappears outside Sentry: 410
	// evidence_missing; reconciliation confirms the loss (no local copy
	// remains) and every public client sees it in custody, the custody
	// listing and the journal.
	cfg := env.PlatformCfg.Archive.S3
	awsCfg, err := awsconf.Load(context.Background(), awsconf.Settings{Region: cfg.Region, Endpoint: cfg.Endpoint, CredentialsFrom: awsconf.SourceStaticFile, CredentialsFile: env.PlatformCfg.Path(cfg.Deleter.File)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	seg := "seg/" + st.Archive.SegmentID + ".dsa"
	if err := objstore.NewS3(awsCfg, cfg.Bucket, cfg.Prefix, cfg.Endpoint).DeleteVersion(context.Background(), seg, st.Archive.VersionID); err != nil {
		t.Fatal(err)
	}
	if _, _, r := rawRead(t, reader, id); r.Status != 410 || r.code() != contract.ErrEvidenceMissing {
		t.Fatalf("read of a missing version: %d %s", r.Status, r.Body)
	}
	env.WaitFor("confirmed loss", 30*time.Second, func() bool {
		return custodyOf(t, reader, id).Archive.State == contract.ArchiveLost
	})
	st = custodyOf(t, reader, id)
	if st.Availability.State != contract.AvailabilityMissing || len(st.Availability.Sources) != 0 || transitions(st) != "queued,committed,lost" ||
		!strings.Contains(st.History[2].Reason, "not found") {
		t.Fatalf("custody after loss %+v", st)
	}
	var page contract.CustodyPage
	reader.do("GET", "/v1/custody?target=demo-web&state=confirmed_lost", nil).into(t, &page)
	if len(page.Records) != 1 || page.Records[0].EvidenceID != id {
		t.Fatalf("lost listing %+v", page)
	}
	if r := reader.do("GET", "/v1/custody?target=other-web&state=confirmed_lost", nil); r.Status != 403 && r.Status != 404 {
		t.Fatalf("cross-target listing: %d %s", r.Status, r.Body)
	}
	if r := reader.do("GET", "/v1/custody?target=demo-web&state=pending", nil); r.Status != 400 {
		t.Fatalf("listing an ordinary state: %d", r.Status)
	}
	var lost int
	for _, ev := range env.Events(contract.EventCustodyChanged) {
		var d contract.CustodyEventData
		json.Unmarshal(ev.Data, &d)
		if d.EvidenceID == id && d.Transition == contract.CustodyLost {
			lost++
		}
	}
	if lost != 1 {
		t.Fatalf("%d lost events", lost)
	}
	if _, _, r := rawRead(t, reader, id); r.Status != 410 || r.code() != contract.ErrEvidenceMissing {
		t.Fatalf("read of a lost record: %d %s", r.Status, r.Body)
	}
	// Audit: every allowed read names its source; every failed read is
	// recorded with its code.
	var sources, failures []string
	for _, e := range rawAudit(t, env, id) {
		switch e.Outcome {
		case "allowed":
			sources = append(sources, e.Source)
		case "failed":
			failures = append(failures, e.Code+"/"+e.Source)
		}
	}
	if strings.Join(sources[:2], ",") != "local,local" || sources[2] != "archive" {
		t.Fatalf("audited sources %v", sources)
	}
	want := map[string]bool{"archive_unavailable/archive": false, "evidence_missing/archive": false}
	for _, f := range failures {
		if _, ok := want[f]; !ok {
			t.Fatalf("unexpected audited failure %s (all %v)", f, failures)
		}
		want[f] = true
	}
	for f, seen := range want {
		if !seen {
			t.Fatalf("failure %s not audited (all %v)", f, failures)
		}
	}
}

// E03-A21/A22 (SC-08): a record whose only local copy was damaged before
// archival is confirmed lost, reads as missing, and after its copy is
// restored it is recovered, archived and read back with the original
// bytes under the same evidence ID, without a second observation.
func TestPublicReadAfterRecoveredLoss(t *testing.T) {
	env, reader, _ := setup(t, testenv.Options{Archive: "local", ArchiveTune: func(a *platform.ArchiveConfig) {
		a.SegmentMaxAgeSeconds, a.SegmentMaxRecords, a.LostRecheckSeconds = 3600, 2, 1
	}})
	blobs := func() map[string][]byte {
		out := map[string][]byte{}
		filepath.Walk(filepath.Join(env.Dir, "platform-state", "blobs"), func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && strings.HasSuffix(p, ".ssb") {
				out[p], _ = os.ReadFile(p)
			}
			return nil
		})
		return out
	}
	fileUpload(t, env)
	x := env.WaitObservations(1, 10*time.Second)[0]
	_, original, r := rawRead(t, reader, x)
	if r.Status != 200 {
		t.Fatalf("first read %d", r.Status)
	}
	saved := blobs()
	if len(saved) == 0 {
		t.Fatal("no blob file to damage")
	}
	for p := range saved {
		os.Remove(p)
	}
	// A second record fills the segment: x's bytes cannot be read, so it is
	// skipped and reconciliation confirms the loss.
	traffic(t, env, "/api/items/1")
	env.WaitFor("confirmed loss", 30*time.Second, func() bool {
		return custodyOf(t, reader, x).Archive.State == contract.ArchiveLost
	})
	if _, _, r := rawRead(t, reader, x); r.Status != 410 || r.code() != contract.ErrEvidenceMissing {
		t.Fatalf("read of the lost record: %d %s", r.Status, r.Body)
	}
	// Restored (for example from a backup): recovered, archived with the
	// next record, and readable with the original bytes.
	for p, data := range saved {
		os.WriteFile(p, data, 0o600)
	}
	env.WaitFor("recovery", 30*time.Second, func() bool {
		return custodyOf(t, reader, x).Archive.State == contract.ArchivePending
	})
	traffic(t, env, "/api/items/2")
	env.WaitFor("commit after recovery", 30*time.Second, func() bool {
		return custodyOf(t, reader, x).Archive.State == contract.ArchiveCommitted
	})
	st := custodyOf(t, reader, x)
	if transitions(st) != "queued,lost,recovered,committed" || strings.Join(st.Availability.Sources, ",") != "local,archive" {
		t.Fatalf("custody after recovery %+v", st)
	}
	raw, body, r := rawRead(t, reader, x)
	if r.Status != 200 || !bytes.Equal(body, original) || raw.EvidenceID != x {
		t.Fatalf("read after recovery: %d %s", r.Status, r.Body)
	}
	if n := len(env.Events(contract.EventObservationRecorded)); n != 3 {
		t.Fatalf("%d observation.recorded events for 3 transactions", n)
	}
}

// E03 SC-08: an archive commitment revises the assurance of the incident
// citing the evidence as an envelope update: no new material revision, no
// second escalation, no re-evaluation.
func TestIncidentAssuranceFollowsCustody(t *testing.T) {
	env, reader, _ := setup(t, testenv.Options{Archive: "local", ArchiveTune: func(a *platform.ArchiveConfig) { a.SegmentMaxAgeSeconds = 1 }})
	traffic(t, env, "/api/diag?host=1.1.1.1;id")
	env.WaitFor("escalation", 10*time.Second, func() bool { return len(env.Events(contract.EventEscalationRaised)) == 1 })
	var esc contract.EscalationEventData
	json.Unmarshal(env.Events(contract.EventEscalationRaised)[0].Data, &esc)
	if esc.Archive != contract.ArchivePending && esc.Archive != contract.ArchiveCommitted {
		t.Fatalf("escalation archive %s", esc.Archive)
	}
	var inc contract.IncidentRevision
	env.WaitFor("committed assurance", 30*time.Second, func() bool {
		reader.do("GET", "/v1/incidents/"+esc.IncidentID, nil).into(t, &inc)
		return inc.Archive == contract.ArchiveCommitted
	})
	if inc.Revision != esc.Revision {
		t.Fatalf("custody made a material revision: %d -> %d", esc.Revision, inc.Revision)
	}
	var stored contract.IncidentRevision
	reader.do("GET", fmt.Sprintf("/v1/incidents/%s/revisions/%d", esc.IncidentID, esc.Revision), nil).into(t, &stored)
	if stored.Archive != esc.Archive {
		t.Fatalf("the immutable revision changed: %s", stored.Archive)
	}
	time.Sleep(500 * time.Millisecond)
	if n := len(env.Events(contract.EventEscalationRaised)); n != 1 {
		t.Fatalf("%d escalations", n)
	}
	if esc.Archive == contract.ArchivePending && inc.EnvelopeRevision < 2 {
		t.Fatalf("envelope revision %d", inc.EnvelopeRevision)
	}
}
