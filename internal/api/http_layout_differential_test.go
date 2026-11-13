package api_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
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
type layoutEntry struct {
	name string
	// decoded is a JSON API reply, compared after the explicit field rules.
	decoded any
	// exact is compared verbatim: evidence bytes are never normalised.
	exact string
}

type layoutTranscript struct {
	raw     []layoutEntry
	names   []string
	entries map[string]string
}

// layoutFieldRules is the complete list of fields whose values legitimately
// differ between two installations running the same scenario. Every other
// value, in particular every content digest, size and data string, is
// compared exactly.
type layoutRule int

const (
	// ruleIdentifier: an installation-specific identifier or keyed value.
	// Replaced by the order of its first appearance, so equality between
	// occurrences is still compared.
	ruleIdentifier layoutRule = iota + 1
	ruleTime                  // an instant of this run
	ruleHTTPDate              // an instant of this run, in a captured header
	ruleMeasured              // a measurement or address of this run
)

var layoutFieldRules = func() map[string]layoutRule {
	rules := map[string]layoutRule{}
	for rule, fields := range map[layoutRule][]string{
		// Evidence, request, connection and incident identities; the producer
		// epoch; handles (keyed by the installation's secret); the incident
		// digest (computed over those identities); a page cursor (which
		// encodes an evidence identity); an event's subject identity.
		ruleIdentifier: {"evidence_id", "final_evidence_id", "evidence", "subject.id", "request_id", "Sentry-Request-Id", "connection_id", "epoch",
			"handle", "path_handle", "value_handle", "incident_id", "digest", "next",
			// Audit entries are numbered in one sequence shared with background
			// operations (gateway acknowledgements), so the number of the entry
			// a raw read wrote is not fixed. That each read wrote its own entry
			// is still compared.
			"access_audit_id"},
		ruleTime: {"observed_at", "started_at", "first_byte_at", "completed_at", "sealed_at", "producer_sealed_at", "local_durable_at", "finalized_at",
			"recorded_at", "reported_at", "escalated_at", "source_observed_at", "updated_at", "revised_at", "first_seen", "last_seen",
			"first_observed_at", "last_observed_at"},
		ruleHTTPDate: {"Date"},
		// Loopback addresses and ports chosen by the operating system, and
		// elapsed times.
		ruleMeasured: {"port", "peer_port", "address", "local_address", "peer_address", "remote_address", "host", "duration_ms", "observed_to_escalation_ms", "durable_to_escalation_ms"},
	} {
		for _, f := range fields {
			rules[f] = rule
		}
	}
	return rules
}()

// ruleFor looks a field up by "parent.field" first, then by its own name.
func ruleFor(parent, key string) layoutRule {
	if r, ok := layoutFieldRules[parent+"."+key]; ok {
		return r
	}
	return layoutFieldRules[key]
}

type layoutNormalizer struct {
	seen map[string]int
	// learned lists identifier values by length, longest first, so they are
	// also recognised inside paths and composite keys.
	learned []string
	t       *testing.T
}

func (n *layoutNormalizer) learn(parent, key string, v any) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			n.learn(key, k, x[k])
		}
	case []any:
		for i := range x {
			n.learn(parent, key, x[i])
		}
	case string:
		if ruleFor(parent, key) == ruleIdentifier && x != "" {
			if _, ok := n.seen[x]; !ok {
				n.seen[x] = len(n.seen) + 1
				n.learned = append(n.learned, x)
			}
		}
	}
}

func (n *layoutNormalizer) render(parent, key string, v any) any {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([][2]any, 0, len(keys))
		for _, k := range keys {
			out = append(out, [2]any{k, n.render(key, k, x[k])})
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = n.render(parent, key, x[i])
		}
		return out
	case string:
		switch ruleFor(parent, key) {
		case ruleIdentifier:
			if x == "" {
				return x
			}
			return fmt.Sprintf("<id %d>", n.seen[x])
		case ruleTime:
			if _, err := time.Parse(time.RFC3339Nano, x); err != nil {
				n.t.Fatalf("field %s is declared an instant and holds %q", key, x)
			}
			return "<time>"
		case ruleHTTPDate:
			if _, err := time.Parse(time.RFC1123, x); err != nil {
				n.t.Fatalf("field %s is declared an HTTP date and holds %q", key, x)
			}
			return "<time>"
		case ruleMeasured:
			return "<measured>"
		}
		// Identifiers also occur inside paths and composite values. Only
		// values already declared identifiers are replaced, and only whole.
		for _, id := range n.learned {
			if len(id) >= 16 && strings.Contains(x, id) {
				x = strings.ReplaceAll(x, id, fmt.Sprintf("<id %d>", n.seen[id]))
			}
		}
		return x
	case float64:
		if ruleFor(parent, key) == ruleMeasured {
			return "<measured>"
		}
		return x
	default:
		return v
	}
}

func (tr *layoutTranscript) add(e layoutEntry) {
	for _, old := range tr.raw {
		if old.name == e.name {
			panic("duplicate transcript entry " + e.name)
		}
	}
	tr.raw = append(tr.raw, e)
}

// finish applies the field rules once the whole run is known, so an
// identifier is numbered by its first declared appearance wherever it occurs.
func (tr *layoutTranscript) finish(t *testing.T) {
	n := &layoutNormalizer{seen: map[string]int{}, t: t}
	for _, e := range tr.raw {
		n.learn("", "", e.decoded)
	}
	sort.SliceStable(n.learned, func(i, j int) bool { return len(n.learned[i]) > len(n.learned[j]) })
	tr.entries = map[string]string{}
	for _, e := range tr.raw {
		tr.names = append(tr.names, e.name)
		if e.decoded == nil {
			tr.entries[e.name] = e.exact
			continue
		}
		raw, _ := json.MarshalIndent(n.render("", "", e.decoded), "", " ")
		tr.entries[e.name] = string(raw)
	}
}

// apiEntry records a JSON API reply.
func apiEntry(t *testing.T, name string, r reply) layoutEntry {
	t.Helper()
	var body any
	if err := json.Unmarshal(r.Body, &body); err != nil {
		t.Fatalf("%s: a JSON reply was expected: %d %q", name, r.Status, r.Body)
	}
	return layoutEntry{name: name, decoded: map[string]any{"status": float64(r.Status), "body": body, "content_type": r.Header.Get("Content-Type")}}
}

// checkBodyDigest verifies a body reply against itself: the digest header
// must be the SHA-256 of exactly the bytes returned.
func checkBodyDigest(r reply) error {
	sum := sha256.Sum256(r.Body)
	if got, want := r.Header.Get("Sentry-Content-SHA256"), hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("content digest header %q does not match the %d returned bytes (%s)", got, len(r.Body), want)
	}
	return nil
}

// bodyEntry records evidence bytes exactly: the full digest of the returned
// bytes and their length, whatever the bytes are. Nothing here is
// normalised, so a one-byte change is a difference.
func bodyEntry(t *testing.T, name string, r reply, declaredSize int64) layoutEntry {
	t.Helper()
	if r.Status != 200 {
		t.Fatalf("%s: %d %s", name, r.Status, r.Body)
	}
	if err := checkBodyDigest(r); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if int64(len(r.Body)) != declaredSize {
		t.Fatalf("%s: %d bytes returned, %d declared", name, len(r.Body), declaredSize)
	}
	sum := sha256.Sum256(r.Body)
	return layoutEntry{name: name, exact: fmt.Sprintf("status %d\nsha256 of returned bytes %s\nlength %d\ncontent type %s", r.Status, hex.EncodeToString(sum[:]), len(r.Body), r.Header.Get("Content-Type"))}
}

// A request "POST=<body> <path>" posts exactly that body.
var layoutRequests = []string{"/api/search?q=one", "/api/items/2", `POST={"k":"payload-A"} /upload`, "/api/search?q=one", "/api/diag?host=1.1.1.1;id", "/"}

// layoutScenario drives one environment and returns its transcript.
func layoutScenario(t *testing.T, opts testenv.Options, requests ...string) *layoutTranscript {
	t.Helper()
	env, reader, defender := setup(t, opts)
	tr := &layoutTranscript{}
	record := func(name string, r reply) reply {
		tr.add(apiEntry(t, name, r))
		return r
	}
	// The gateway must have applied the policy set the platform published
	// before any exchange is captured, so every record names that revision.
	var policyRevision uint64
	env.WaitFor("the gateway to apply the published policy set", 15*time.Second, func() bool {
		policyRevision, _ = env.Gateway.Executor.Installed()
		return policyRevision >= 1
	})
	// One exchange at a time, each committed before the next is sent, so the
	// commit order is the same in every run.
	if len(requests) == 0 {
		requests = layoutRequests
	}
	var ids []string
	for i, p := range requests {
		if body, path, ok := strings.Cut(strings.TrimPrefix(p, "POST="), " "); ok && strings.HasPrefix(p, "POST=") {
			resp, err := httpClient.Post(env.GatewayURL()+path, "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		} else {
			traffic(t, env, p)
		}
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
		if raw.Record.HTTP == nil || raw.Record.HTTP.Decision.PolicySetRevision != policyRevision {
			t.Fatalf("%s: the record does not name the applied policy set revision %d: %s", name, policyRevision, r.Body)
		}
		for _, b := range raw.BodyURLs {
			tr.add(bodyEntry(t, name+"body "+b.Part, reader.do("GET", b.Path, nil), b.Size))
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
	if got, _ := env.Gateway.Executor.Installed(); got != policyRevision {
		t.Fatalf("the applied policy set changed during the scenario: %d then %d", policyRevision, got)
	}
	tr.finish(t)
	return tr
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

func writeLayoutTranscript(t *testing.T, path string, tr *layoutTranscript) {
	t.Helper()
	var b strings.Builder
	for _, name := range tr.names {
		b.WriteString("=== " + name + "\n" + tr.entries[name] + "\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPLayoutDifferentialScenario(t *testing.T) {
	first := layoutScenario(t, testenv.Options{InlineCommit: true})
	second := layoutScenario(t, testenv.Options{InlineCommit: true})
	if out := os.Getenv("SENTRY_E11_DIFFERENTIAL_OUT"); out != "" {
		writeLayoutTranscript(t, out, first)
		writeLayoutTranscript(t, out+".second", second)
	}
	if len(first.names) < 40 {
		t.Fatalf("the scenario observed too little to be an oracle: %d entries", len(first.names))
	}
	compareLayoutTranscripts(t, first, second)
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

// Evidence bytes are compared exactly. A request body that differs in one
// byte, at the same length and still valid JSON, must be reported as a
// difference in that body and nowhere be normalised away.
func TestHTTPLayoutDifferentialDetectsAOneByteBodyChange(t *testing.T) {
	first := layoutScenario(t, testenv.Options{InlineCommit: true})
	changed := append([]string(nil), layoutRequests...)
	changed[2] = `POST={"k":"payload-B"} /upload`
	if len(changed[2]) != len(layoutRequests[2]) {
		t.Fatal("the changed body must have the same length")
	}
	second := layoutScenario(t, testenv.Options{InlineCommit: true}, changed...)
	const body = "exchange 2 body request_body"
	if first.entries[body] == "" || first.entries[body] == second.entries[body] {
		t.Fatalf("a one-byte change of the request body was not detected:\n%s\n%s", first.entries[body], second.entries[body])
	}
	// The record's own accounting of that body differs too, and the bodies
	// that did not change still compare equal.
	if first.entries["exchange 2 raw access"] == second.entries["exchange 2 raw access"] {
		t.Fatal("the raw record of a changed body compared equal")
	}
	for _, same := range []string{"exchange 0 body response_body", "exchange 3 body response_body", "exchange 1 raw access"} {
		if first.entries[same] == "" || first.entries[same] != second.entries[same] {
			t.Fatalf("%s differs although only exchange 2 changed", same)
		}
	}
}

// The parts of the oracle that could hide a change, checked directly.
func TestHTTPLayoutDifferentialOracleRules(t *testing.T) {
	// A digest header that is not the digest of the returned bytes.
	good := sha256.Sum256([]byte("abc"))
	h := http.Header{}
	h.Set("Sentry-Content-SHA256", hex.EncodeToString(good[:]))
	if err := checkBodyDigest(reply{Status: 200, Body: []byte("abc"), Header: h}); err != nil {
		t.Fatal("a correct digest was refused:", err)
	}
	if err := checkBodyDigest(reply{Status: 200, Body: []byte("abd"), Header: h}); err == nil {
		t.Fatal("a digest header that does not match the returned bytes was accepted")
	}
	if err := checkBodyDigest(reply{Status: 200, Body: []byte("abc"), Header: http.Header{}}); err == nil {
		t.Fatal("a missing digest header was accepted")
	}
	// Same-length bodies that differ in one byte, JSON or not.
	entry := func(body string) string {
		sum := sha256.Sum256([]byte(body))
		h := http.Header{}
		h.Set("Sentry-Content-SHA256", hex.EncodeToString(sum[:]))
		return bodyEntry(t, "body", reply{Status: 200, Body: []byte(body), Header: h}, int64(len(body))).exact
	}
	for _, pair := range [][2]string{{"abc", "abd"}, {`{"a":1}`, `{"a":2}`}, {`"x"`, `"y"`}} {
		if entry(pair[0]) == entry(pair[1]) {
			t.Fatalf("bodies %q and %q compared equal", pair[0], pair[1])
		}
	}
	// A value in a field with no rule is compared exactly, whatever it looks
	// like; a declared identifier keeps its equality structure.
	render := func(v map[string]any) string {
		tr := &layoutTranscript{}
		tr.add(layoutEntry{name: "x", decoded: v})
		tr.finish(t)
		return tr.entries["x"]
	}
	hexA, hexB := strings.Repeat("ab", 32), strings.Repeat("ac", 32)
	if render(map[string]any{"sha256": hexA}) == render(map[string]any{"sha256": hexB}) {
		t.Fatal("two different content digests compared equal")
	}
	if render(map[string]any{"note": "ev1_" + hexA[:32]}) == render(map[string]any{"note": "ev1_" + hexB[:32]}) {
		t.Fatal("identifier-shaped data in an undeclared field was normalised")
	}
	if render(map[string]any{"evidence_id": "ev1_" + hexA[:32]}) != render(map[string]any{"evidence_id": "ev1_" + hexB[:32]}) {
		t.Fatal("a declared identifier did not normalise")
	}
	two := func(a, b string) map[string]any {
		return map[string]any{"list": []any{map[string]any{"evidence_id": a}, map[string]any{"evidence_id": b}}}
	}
	if render(two("ev1_a", "ev1_a")) == render(two("ev1_a", "ev1_b")) {
		t.Fatal("the equality of two identifiers was lost")
	}
}
