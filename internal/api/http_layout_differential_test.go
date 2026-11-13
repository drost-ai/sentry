package api_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// The E11 differential suite. One fixed scenario is run against two
// environments and everything a client can observe is compared: public
// reads, bodies, events and incident documents. Values that legitimately
// differ between two installations (identifiers, keyed handles, digests,
// times, addresses) are replaced by the order of their first appearance, so
// the comparison still proves that the same things are equal to each other
// and appear in the same places.
//
// Today both sides use the ordinary HTTP layout: the suite proves its own
// determinism, which is the precondition for using it as the oracle when the
// second side stores HTTP exchanges in evidence groups.
//
// Not yet covered, and required before the grouped layout is enabled:
// expiry, holds, preservation, restart, and an action created from an
// exchange and verified after its group is retired.
type layoutTranscript struct {
	names   []string
	entries map[string]string
}

func (tr *layoutTranscript) add(name string, v any) {
	if _, dup := tr.entries[name]; dup {
		panic("duplicate transcript entry " + name)
	}
	tr.names = append(tr.names, name)
	raw, _ := json.MarshalIndent(v, "", " ")
	tr.entries[name] = string(raw)
}

var (
	diffDate  = regexp.MustCompile(`(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT`)
	diffTime  = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})`)
	diffToken = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b[a-z][a-z0-9]{0,6}_[a-z0-9]{10,}\b|\b[0-9a-f]{16,}\b|\b[a-z2-7]{26}\b|\b[A-Za-z0-9_-]{40,}={0,2}`)
	diffAddr  = regexp.MustCompile(`(127\.0\.0\.1|\[::1\]|localhost):\d+`)
)

// volatile names fields whose values are measurements of this run, not
// behaviour: they are compared for presence only.
func volatile(key string) bool {
	// policy_set_revision is what the gateway had applied when it captured
	// the exchange: a startup race of the fixture, carried inside the
	// authenticated record, which storage cannot alter field by field.
	if key == "port" || key == "policy_set_revision" {
		return true
	}
	for _, part := range []string{"duration", "elapsed", "latency", "_ms", "_ns", "_port", "bytes_per", "server_time"} {
		if strings.Contains(key, part) {
			return true
		}
	}
	return false
}

type layoutNormalizer struct{ seen map[string]int }

// opaqueKeys names fields whose whole value is an installation-specific
// identifier with no recognisable shape.
var opaqueKeys = map[string]bool{"epoch": true, "next": true, "next_cursor": true, "cursor": true}

func (n *layoutNormalizer) token(tok string) string {
	id, ok := n.seen[tok]
	if !ok {
		id = len(n.seen) + 1
		n.seen[tok] = id
	}
	return fmt.Sprintf("<id %d>", id)
}

func (n *layoutNormalizer) text(s string) string {
	s = diffTime.ReplaceAllString(s, "<time>")
	s = diffDate.ReplaceAllString(s, "<time>")
	s = diffAddr.ReplaceAllString(s, "<addr>")
	return diffToken.ReplaceAllStringFunc(s, n.token)
}

func (n *layoutNormalizer) value(key string, v any) any {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		// An ordered rendering: identifiers are numbered in a stable order.
		out := make([][2]any, 0, len(keys))
		for _, k := range keys {
			out = append(out, [2]any{k, n.value(k, x[k])})
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = n.value(key, x[i])
		}
		return out
	case string:
		if volatile(key) && x != "" {
			return "<measured>"
		}
		if opaqueKeys[key] && x != "" {
			return n.token(x)
		}
		return n.text(x)
	case float64:
		if volatile(key) {
			return "<measured>"
		}
		return x
	default:
		return v
	}
}

func (n *layoutNormalizer) reply(r reply) any {
	out := map[string]any{"status": r.Status}
	var decoded any
	if json.Unmarshal(r.Body, &decoded) == nil {
		out["body"] = decoded
	} else {
		sum := sha256.Sum256(r.Body)
		out["body_sha256_of_exact_bytes"], out["body_length"] = "exact:"+hex.EncodeToString(sum[:8]), len(r.Body)
	}
	for _, h := range []string{"Content-Type", "Sentry-Content-SHA256", "Cache-Control"} {
		if v := r.Header.Get(h); v != "" {
			out["header "+h] = v
		}
	}
	return out
}

var layoutRequests = []string{"/api/search?q=one", "/api/items/2", "POST /upload", "/api/search?q=one", "/api/diag?host=1.1.1.1;id", "/"}

// layoutScenario drives one environment and returns its transcript.
func layoutScenario(t *testing.T, opts testenv.Options, requests ...string) *layoutTranscript {
	t.Helper()
	env, reader, defender := setup(t, opts)
	tr := &layoutTranscript{entries: map[string]string{}}
	n := &layoutNormalizer{seen: map[string]int{}}
	record := func(name string, r reply) reply {
		tr.add(name, n.value("", toAny(n.reply(r))))
		return r
	}
	// One exchange at a time, each committed before the next is sent, so the
	// commit order is the same in every run.
	if len(requests) == 0 {
		requests = layoutRequests
	}
	var ids []string
	for i, p := range requests {
		traffic(t, env, p)
		ids = env.WaitTransactions(i+1, 15*time.Second)
	}
	env.WaitFor("escalation", 15*time.Second, func() bool { return len(env.Events(contract.EventEscalationRaised)) == 1 })

	// Queries: everything, paged, and filtered.
	after := ""
	for page := 0; page < 8; page++ {
		r := record(fmt.Sprintf("observations page %d", page), reader.do("POST", "/v1/observations/query", contract.ObservationQuery{Target: "demo-web", Limit: 4, After: after}))
		var p contract.ObservationPage
		r.into(t, &p)
		if p.Next == "" {
			break
		}
		after = p.Next
	}
	record("observations filtered by route and method", reader.do("POST", "/v1/observations/query", contract.ObservationQuery{Target: "demo-web", Methods: []string{"GET"}, RouteIDs: []string{"search"}}))
	record("features of every exchange", reader.do("POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: ids}))
	record("custody list", reader.do("GET", "/v1/custody?target=demo-web&state=overdue", nil))

	// Each exchange by identity: projection, custody, raw record and bodies.
	for i, id := range ids {
		name := fmt.Sprintf("exchange %d ", i)
		record(name+"observation", reader.do("GET", "/v1/observations/"+id, nil))
		record(name+"custody", reader.do("GET", "/v1/evidence/"+id+"/custody", nil))
		record(name+"raw read refused without the capability", defender.do("POST", "/v1/evidence/"+id+"/access", contract.RawAccessRequest{Reason: "differential"}))
		r := record(name+"raw access", reader.do("POST", "/v1/evidence/"+id+"/access", contract.RawAccessRequest{Reason: "differential"}))
		var raw contract.RawEvidence
		r.into(t, &raw)
		for _, b := range raw.BodyURLs {
			record(name+"body "+b.Part, reader.do("GET", b.Path, nil))
		}
		if raw.Record.HTTP != nil && raw.Record.HTTP.RequestID != "" {
			record(name+"transaction", reader.do("GET", "/v1/transactions/"+raw.Record.HTTP.RequestID+"?target=demo-web", nil))
		}
	}
	// Identities that do not exist, and a sensor route asked about HTTP evidence.
	record("unknown observation", reader.do("GET", "/v1/observations/ev1_"+strings.Repeat("0", 32), nil))
	record("sensor route for an http exchange", reader.do("GET", "/v1/sensor/observations/"+ids[0], nil))

	// The journal as a client reads it.
	for _, types := range []string{"observation.recorded", "escalation.raised"} {
		page, r := readEvents(reader, "", "&types="+types)
		record("events "+types, r)
		if len(page.Events) == 0 {
			t.Fatalf("no %s events", types)
		}
	}
	// The incident raised by the fifth exchange.
	var esc contract.EscalationEventData
	json.Unmarshal(env.Events(contract.EventEscalationRaised)[0].Data, &esc)
	record("incident list", reader.do("GET", "/v1/incidents?target=demo-web", nil))
	record("incident", reader.do("GET", "/v1/incidents/"+esc.IncidentID, nil))
	record("incident lifecycle", reader.do("GET", "/v1/incidents/"+esc.IncidentID+"/lifecycle", nil))
	record("incident revision 1", reader.do("GET", "/v1/incidents/"+esc.IncidentID+"/revisions/1", nil))
	return tr
}

func toAny(v any) any {
	raw, _ := json.Marshal(v)
	var out any
	json.Unmarshal(raw, &out)
	return out
}

func compareLayoutTranscripts(t *testing.T, a, b *layoutTranscript) {
	t.Helper()
	if strings.Join(a.names, "\n") != strings.Join(b.names, "\n") {
		t.Fatalf("the two sides observed different things:\n%v\n%v", a.names, b.names)
	}
	different := 0
	for _, name := range a.names {
		if a.entries[name] == b.entries[name] {
			continue
		}
		different++
		la, lb := strings.Split(a.entries[name], "\n"), strings.Split(b.entries[name], "\n")
		for i := 0; i < len(la) && i < len(lb); i++ {
			if la[i] != lb[i] {
				from := max(0, i-6)
				t.Errorf("%s differs at line %d:\n--- first\n%s\n--- second\n%s", name, i, strings.Join(la[from:min(len(la), i+4)], "\n"), strings.Join(lb[from:min(len(lb), i+4)], "\n"))
				break
			}
		}
		if len(la) != len(lb) {
			t.Errorf("%s differs in length: %d and %d lines", name, len(la), len(lb))
		}
	}
	if different > 0 {
		t.Fatalf("%d of %d observations differ", different, len(a.names))
	}
}

func TestHTTPLayoutDifferentialScenario(t *testing.T) {
	first := layoutScenario(t, testenv.Options{InlineCommit: true})
	second := layoutScenario(t, testenv.Options{InlineCommit: true})
	if len(first.names) < 40 {
		t.Fatalf("the scenario observed too little to be an oracle: %d entries", len(first.names))
	}
	compareLayoutTranscripts(t, first, second)
	if out := os.Getenv("SENTRY_E11_DIFFERENTIAL_OUT"); out != "" {
		var b strings.Builder
		for _, name := range first.names {
			b.WriteString("=== " + name + "\n" + first.entries[name] + "\n")
		}
		if err := os.WriteFile(out, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// The oracle must notice small behavioural differences: a query value that
// repeats in one run and not in the other changes only which handles are
// equal to each other.
func TestHTTPLayoutDifferentialDetectsAChangedEquality(t *testing.T) {
	first := layoutScenario(t, testenv.Options{InlineCommit: true})
	changed := append([]string(nil), layoutRequests...)
	changed[3] = "/api/search?q=two"
	second := layoutScenario(t, testenv.Options{InlineCommit: true}, changed...)
	same := 0
	for _, name := range first.names {
		if first.entries[name] == second.entries[name] {
			same++
		}
	}
	if same == len(first.names) {
		t.Fatal("two runs that differ only in a repeated query value compared equal")
	}
}
