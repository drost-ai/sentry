package api_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

// filesContaining lists the files under dir that contain marker.
func filesContaining(t *testing.T, dir string, marker string) []string {
	t.Helper()
	var hits []string
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if data, err := os.ReadFile(path); err == nil && bytes.Contains(data, []byte(marker)) {
			rel, _ := filepath.Rel(dir, path)
			hits = append(hits, rel)
		}
		return nil
	})
	return hits
}

func assessmentRequest(ids []string, summary, agent, key string) contract.AssessmentRequest {
	return contract.AssessmentRequest{Target: "demo-web", Citations: ids, Verdict: contract.VerdictBenign, Confidence: "high",
		Summary: summary, AgentName: agent, AgentVersion: "1", IdempotencyKey: key}
}

// PF-12 R3-01: an assessment that quotes encrypted evidence does not create a
// plaintext copy of it. The summary and the agent's name and version are
// sealed at rest, across restart, in every state file and log, while
// retrieval and idempotent replay still return them; the journal event
// carries only metadata.
func TestAssessmentContentStaysEncryptedAtRest(t *testing.T) {
	const (
		quoted = "synthetic-private-evidence-8f67c214"
		agent  = "agent-name-8f67c214"
	)
	env, _, defender := setup(t, testenv.Options{})
	traffic(t, env, "/api/search?q="+quoted)
	ids := env.WaitObservations(1, 10*time.Second)
	if hits := filesContaining(t, env.Dir, quoted); len(hits) > 0 {
		t.Fatalf("setup: evidence value already in plaintext: %v", hits)
	}
	req := assessmentRequest(ids, "Observed request contains "+quoted, agent, "r3-assessment-custody")
	r := defender.do("POST", "/v1/assessments", req)
	if r.Status != 201 {
		t.Fatalf("submit: %d %s", r.Status, r.Body)
	}
	var original contract.Assessment
	r.into(t, &original)
	if original.Summary != req.Summary || original.AgentName != agent {
		t.Fatalf("submitted assessment %+v", original)
	}
	for _, ev := range env.Events(contract.EventAssessmentRecorded) {
		if bytes.Contains(ev.Data, []byte(quoted)) || bytes.Contains(ev.Data, []byte(agent)) {
			t.Fatalf("journal event carries assessment content: %s", ev.Data)
		}
	}
	logs := env.PlatformLogs.String()
	env.StopGateway()
	env.StopPlatform()
	for _, m := range []string{quoted, agent} {
		if hits := filesContaining(t, env.Dir, m); len(hits) > 0 || bytes.Contains([]byte(logs), []byte(m)) {
			t.Fatalf("%s in plaintext at rest: %v", m, hits)
		}
	}
	env.StartPlatform()
	defender.base = env.PlatformURL()
	var replay, got contract.Assessment
	defender.do("POST", "/v1/assessments", req).into(t, &replay)
	defender.do("GET", "/v1/assessments/"+original.AssessmentID, nil).into(t, &got)
	if replay.AssessmentID != original.AssessmentID || got.Summary != req.Summary || got.AgentName != agent || got.AgentVersion != "1" {
		t.Fatalf("after restart: replay %s, read %+v", replay.AssessmentID, got)
	}
	logs = env.PlatformLogs.String()
	env.StopPlatform()
	for _, m := range []string{quoted, agent} {
		if hits := filesContaining(t, env.Dir, m); len(hits) > 0 || bytes.Contains([]byte(logs), []byte(m)) {
			t.Fatalf("%s in plaintext at rest after restart: %v", m, hits)
		}
	}
}

// rewrite replaces fields of the stored assessment id.
func rewrite(t *testing.T, env *testenv.Env, id string, mutate func(rec map[string]any)) {
	t.Helper()
	if err := env.Store().Update(func(tx *store.Tx) error {
		var rec map[string]any
		if err := json.Unmarshal(tx.GetRaw("assessments", id), &rec); err != nil {
			return err
		}
		mutate(rec)
		return tx.Put("assessments", id, rec)
	}); err != nil {
		t.Fatal(err)
	}
}

// Sealed content is bound to its assessment and target: content moved to
// another assessment, or a record whose target was changed, fails
// authentication on read and on replay; it is never served as the other
// record's text.
func TestAssessmentContentIsBoundToItsRecord(t *testing.T) {
	env, _, defender := setup(t, testenv.Options{})
	traffic(t, env, "/api/search?q=bound")
	ids := env.WaitObservations(1, 10*time.Second)
	var a1, a2 contract.Assessment
	req1 := assessmentRequest(ids, "first summary", "agent-one", "r3-bound-0001")
	defender.do("POST", "/v1/assessments", req1).into(t, &a1)
	defender.do("POST", "/v1/assessments", assessmentRequest(ids, "second summary", "agent-two", "r3-bound-0002")).into(t, &a2)
	var sealed1, sealed2 any
	env.Store().View(func(tx *store.Tx) error {
		var r1, r2 map[string]any
		json.Unmarshal(tx.GetRaw("assessments", a1.AssessmentID), &r1)
		json.Unmarshal(tx.GetRaw("assessments", a2.AssessmentID), &r2)
		sealed1, sealed2 = r1["sealed_content"], r2["sealed_content"]
		return nil
	})
	rewrite(t, env, a1.AssessmentID, func(rec map[string]any) { rec["sealed_content"] = sealed2 })
	for _, r := range []reply{defender.do("GET", "/v1/assessments/"+a1.AssessmentID, nil), defender.do("POST", "/v1/assessments", req1)} {
		if r.Status != 500 || bytes.Contains(r.Body, []byte("second summary")) {
			t.Fatalf("moved content: %d %s", r.Status, r.Body)
		}
	}
	rewrite(t, env, a1.AssessmentID, func(rec map[string]any) { rec["sealed_content"], rec["target"] = sealed1, "other-web" })
	if r := defender.do("GET", "/v1/assessments/"+a1.AssessmentID, nil); r.Status != 500 || bytes.Contains(r.Body, []byte("first summary")) {
		t.Fatalf("record with a changed target: %d %s", r.Status, r.Body)
	}
	rewrite(t, env, a1.AssessmentID, func(rec map[string]any) { rec["target"] = "demo-web" })
	var back contract.Assessment
	if r := defender.do("GET", "/v1/assessments/"+a1.AssessmentID, nil); r.Status != 200 {
		t.Fatalf("restored record: %d %s", r.Status, r.Body)
	} else if r.into(t, &back); back.Summary != "first summary" {
		t.Fatalf("restored record: %+v", back)
	}
}

// Assessments stored in plaintext by earlier builds are sealed by the
// one-time upgrade at start: content is kept, retrieval and replay work,
// and no plaintext stays in the live record.
func TestLegacyAssessmentsAreSealedByTheUpgrade(t *testing.T) {
	const quoted = "legacy-assessment-value-8f67c214"
	env, _, defender := setup(t, testenv.Options{})
	traffic(t, env, "/api/search?q=legacy")
	ids := env.WaitObservations(1, 10*time.Second)
	req := assessmentRequest(ids, "Legacy summary quoting "+quoted, "legacy-agent", "r3-legacy-0001")
	var a contract.Assessment
	defender.do("POST", "/v1/assessments", req).into(t, &a)
	// The b106c26 form: the contract record in plaintext, no sealed content.
	if err := env.Store().Update(func(tx *store.Tx) error {
		if err := tx.Put("assessments", a.AssessmentID, a); err != nil {
			return err
		}
		return tx.Delete("action_migrations", "sealed-assessments")
	}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rawAssessment(t, env, a.AssessmentID), []byte(quoted)) {
		t.Fatal("fixture is not in the legacy form")
	}
	env.StopGateway()
	env.StopPlatform()
	env.StartPlatform()
	defender.base = env.PlatformURL()
	if raw := rawAssessment(t, env, a.AssessmentID); bytes.Contains(raw, []byte(quoted)) || !bytes.Contains(raw, []byte(`"sealed_content"`)) {
		t.Fatalf("assessment after upgrade: %s", raw)
	}
	var got, replay contract.Assessment
	defender.do("GET", "/v1/assessments/"+a.AssessmentID, nil).into(t, &got)
	defender.do("POST", "/v1/assessments", req).into(t, &replay)
	if got.Summary != req.Summary || got.AgentName != "legacy-agent" || replay.AssessmentID != a.AssessmentID {
		t.Fatalf("after upgrade: read %+v, replay %s", got, replay.AssessmentID)
	}
}

func rawAssessment(t *testing.T, env *testenv.Env, id string) []byte {
	t.Helper()
	var raw []byte
	env.Store().View(func(tx *store.Tx) error {
		raw = append(raw, tx.GetRaw("assessments", id)...)
		return nil
	})
	return raw
}
