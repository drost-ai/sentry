"""E01 end-to-end qualification scenario (deterministic contract client).

Drives the running local foundation through the public HTTP API only:
real traffic -> encrypted evidence -> escalation -> standing-grant action ->
gateway denial before the upstream with benign traffic preserved ->
independent verification -> release and expiry -> restart with stable
identity, plus negative authority cases.

This is a conformance harness, not an agent: every decision below is a fixed
rule chosen by the test author. Passing it says nothing about AI judgment.

Inputs it reads: the profile (URLs), its own owner-only token and grant
files, and the synthetic fixture's introspection endpoint (to prove whether a
request reached the upstream). It never reads the platform catalog, spool or
evidence files. Restarts are requested through drostctl, as an operator
would. The JSON report contains identifiers, timings and check results only:
no tokens, request values or bodies.
"""

import argparse
import base64
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from sentry_contract_client import APIError, SentryClient, read_token  # noqa: E402

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

ACTIVE_STATES = {"authorized", "dispatched", "outcome_unknown", "applied", "verified", "verification_failed"}


class Scenario:
    def __init__(self, profile_path, drostctl):
        with open(profile_path, encoding="utf-8") as f:
            self.profile = json.load(f)
        self.profile_path = profile_path
        self.drostctl = drostctl
        state = os.path.join(os.path.dirname(os.path.abspath(profile_path)), self.profile["state_dir"])
        self.clients_dir = os.path.join(state, "secrets", "clients")
        self.platform = "http://" + self.profile["platform"]["listen"]
        self.gateway = "http://" + self.profile["gateway"]["listen"]
        self.introspect = "http://" + self.profile["fixture"]["introspection_listen"]
        self.target = self.profile["target"]["id"]
        self.defender = self.client("defender")
        self.defender_b = self.client("defender-b")
        self.reader = self.client("reader")
        self.grant = self.grant_ref("defender")
        self.grant_b = self.grant_ref("defender-b")
        self.checks = []
        self.timings = {}
        self.ids = {}
        self.run_id = str(int(time.time() * 1000))
        self.key_seq = 0

    def client(self, name):
        return SentryClient(self.platform, read_token(os.path.join(self.clients_dir, name + ".token")))

    def grant_ref(self, name):
        with open(os.path.join(self.clients_dir, name + ".grant.json"), encoding="utf-8") as f:
            return json.load(f)

    # Reporting.
    def check(self, cid, ok, detail="", acceptance=None):
        self.checks.append({"id": cid, "passed": bool(ok), "detail": str(detail)[:300], "acceptance": acceptance or []})
        print(("PASS " if ok else "FAIL ") + cid + (": " + str(detail)[:160] if detail else ""), file=sys.stderr)

    def pids(self):
        """Operator view of component instances: native PIDs from drostctl
        status, or Compose container IDs (stop removes containers)."""
        if self.profile["mode"] == "compose":
            out = subprocess.run(["docker", "ps", "--filter", "label=com.docker.compose.project=drost-sentry-dev",
                                  "--format", '{{.Label "com.docker.compose.service"}} {{.ID}}'], check=True, capture_output=True, text=True).stdout
            return dict(line.split() for line in out.splitlines() if line.strip())
        out = subprocess.run([self.drostctl, "local", "status", "-profile", self.profile_path], check=True, capture_output=True, text=True).stdout
        return {p["name"]: p.get("pid") for p in json.loads(out)["processes"] if p["running"]}

    def key(self, label):
        self.key_seq += 1
        return f"e01-{self.run_id}-{label}-{self.key_seq:04d}"

    # Traffic through the gateway (harmless synthetic requests only).
    def send(self, path, marker=None, headers=None, method="GET"):
        req = urllib.request.Request(self.gateway + path, method=method, headers=dict(headers or {}))
        if marker:
            req.add_header("X-Fixture-Marker", marker)
        try:
            with OPENER.open(req, timeout=30) as resp:
                resp.read()
                return resp.status, dict(resp.headers)
        except urllib.error.HTTPError as err:
            err.read()
            return err.code, dict(err.headers)

    def received(self, marker):
        url = self.introspect + "/__fixture/received?marker=" + urllib.parse.quote(marker)
        with OPENER.open(url, timeout=10) as resp:
            return json.loads(resp.read())["received"]

    def wait(self, what, fn, timeout=30.0, interval=0.2):
        deadline = time.time() + timeout
        while time.time() < deadline:
            value = fn()
            if value:
                return value
            time.sleep(interval)
        raise TimeoutError("timed out waiting for " + what)

    def events(self, client, cursor, types):
        out = []
        while True:
            page = client.events(cursor=cursor, limit=500, types=types, target=self.target)
            out.extend(page["events"])
            cursor = page["next_cursor"]
            if not page["events"]:
                return out, cursor

    def find_observation(self, marker, client=None):
        """Find a committed observation by marker using raw access (reader)."""
        client = client or self.reader
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 600))
        for obs in reversed(list(client.iter_observations(self.target, limit=200, since=since, include_probes=False))):
            if obs.get("kind") != "http_transaction":
                continue
            raw = client.raw_access(obs["evidence_id"], "qualification: locate marked request")
            hdrs = raw["record"]["http"]["request"]["headers"]
            if hdrs.get("X-Fixture-Marker", [None])[0] == marker:
                return obs, raw
        return None

    def measure_burst(self, n):
        """Delivery throughput: n back-to-back benign requests, then how long
        until each was local_durable (platform timestamps)."""
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 1))
        t0 = time.time()
        for i in range(n):
            self.send(f"/api/items/{i % 10}", marker=f"burst-{self.run_id}-{i}")
        sent_s = time.time() - t0

        def durable():
            obs = [o for o in self.reader.iter_observations(self.target, limit=200, since=since)
                   if o["kind"] == "http_transaction" and o["durability"].get("local_durable_at")]
            return obs if len(obs) >= n else None
        obs = self.wait("burst durable", durable, 120, 0.5)[-n:]
        lat = sorted(int((parse_ts(o["durability"]["local_durable_at"]) - parse_ts(o["observed_at"])) * 1000) for o in obs)
        span = max(parse_ts(o["durability"]["local_durable_at"]) for o in obs) - min(parse_ts(o["observed_at"]) for o in obs)
        self.timings["burst"] = {"requests": n, "send_s": round(sent_s, 2), "drain_records_per_s": round(n / span, 1),
                                 "observed_to_local_durable_ms": {"min": lat[0], "median": lat[n // 2], "max": lat[-1]}}
        self.check("measurement.burst_became_durable", True, json.dumps(self.timings["burst"]), ["E01-A02"])

    def action_request(self, deny, duration, citations, incident=None, mode="enforce", grant=None, client=None, key_label="act", exemption=None, typ="gateway.request_deny"):
        grant = grant or self.grant
        client = client or self.defender
        spec = {"exemption": exemption} if exemption else {"deny": deny}
        preview = client.preview(dict(spec, type=typ, target=self.target))
        req = {
            "format": "drost.sentry.action-request.v1", "type": typ, "target": self.target, "mode": mode,
            "duration_seconds": duration, "grant_id": grant["grant_id"], "grant_revision": grant["revision"],
            "preview_id": preview["preview_id"], "citations": {"evidence_ids": citations},
            "reason": "Deterministic qualification rule: deny the synthetic scanner marker on the search route.",
            "idempotency_key": self.key(key_label), "agent_name": "e01-contract-client", "agent_version": "1.0.0",
        }
        if incident:
            req["citations"]["incident_id"] = incident["incident_id"]
            req["citations"]["incident_revision"] = incident["revision"]
        if exemption:
            req["exemption"] = exemption
        else:
            req["deny"] = deny
        return preview, req

    @staticmethod
    def denial(fn):
        """The APIError fn raised, or None if it succeeded."""
        try:
            fn()
        except APIError as err:
            return err
        return None

    def expect_denied(self, cid, fn, code, acceptance):
        try:
            fn()
            self.check(cid, False, "accepted", acceptance)
        except APIError as err:
            self.check(cid, err.code == code, f"{err.status} {err.code}", acceptance)

    def wait_action(self, client, action_id, states, timeout=30.0):
        return self.wait(f"action {action_id} in {states}", lambda: (lambda a: a if a["state"] in states else None)(client.action(action_id)), timeout)

    # Scenario.
    def run(self):
        t_start = time.time()
        caps = self.defender.capabilities()
        impl = {c["id"]: c["status"] for c in caps["capabilities"]}
        self.check("capabilities.discovered", caps["api_version"] == "v1" and impl.get("actions.gateway_request_deny") == "implemented", caps["profile"], ["E01-A15"])
        self.check("capabilities.unavailable_is_reported", all(impl.get(c) == "unavailable" for c in ["evidence.remote_archive", "agents.ai_reasoning", "actions.workload_containment", "actions.body_streaming_termination", "evidence.kernel_process_flow_audit"]), "", ["E01-A15"])
        # A previous interrupted run may have left controls active; their
        # owners release them (the ordinary owner path, not an operator one).
        leftovers = 0
        for client, grant in ((self.defender, self.grant), (self.defender_b, self.grant_b)):
            for a in client.actions(self.target):
                if a["owner"] == grant["principal"] and a["state"] in ACTIVE_STATES:
                    client.revoke_action(a["action_id"], "qualification preflight: release leftover control")
                    self.wait_action(client, a["action_id"], {"reverted", "expired"})
                    leftovers += 1
        self.check("preflight.no_owned_controls_active", True, f"released {leftovers} leftover controls")
        _, cursor = self.events(self.defender, "", ["escalation.raised"])

        # 1-2. Benign and controlled suspicious traffic.
        # A fixed legitimate baseline that outweighs the run's own scanner
        # traffic, so repeated runs inside the platform's 1-hour impact window
        # keep a realistic mix (the impact limit is exercised separately).
        benign = [f"/api/search?q=books{i}" for i in range(30)] + ["/"] + [f"/api/items/{i}" for i in range(9)]
        for i, path in enumerate(benign):
            status, _ = self.send(path, marker=f"benign-{self.run_id}-{i}")
            if status != 200:
                self.check("traffic.benign_forwarded", False, f"{path} -> {status}")
        ok = all(len(self.received(f"benign-{self.run_id}-{i}")) == 1 for i in range(len(benign)))
        self.check("traffic.benign_reached_upstream", ok, f"{len(benign)} requests", ["E01-A02"])
        # Let the benign burst become durable first, so the escalation timing
        # below measures the pipeline rather than the delivery queue (burst
        # throughput is measured separately at the end).
        self.wait("benign burst durable", lambda: self.find_observation(f"benign-{self.run_id}-{len(benign) - 1}"), 60)
        self.send("/api/search?q=scan", marker=f"scan-{self.run_id}", headers={"X-Synthetic-Scanner": "1"})
        self.send("/api/diag?host=127.0.0.1;id", marker=f"diag-{self.run_id}", headers={"X-Synthetic-Scanner": "1"})
        self.check("traffic.suspicious_reached_upstream_before_action", len(self.received(f"diag-{self.run_id}")) == 1, "", ["E01-A02"])

        # 3. Evidence and findings over the public API.
        found = self.wait("scan observation", lambda: self.find_observation(f"scan-{self.run_id}"), 20)
        self.check("evidence.raw_readable_with_grant", found is not None, "", ["E01-A02", "E01-A05"])
        scan_obs, scan_raw = found
        try:
            esc = self.wait("escalation", lambda: self.events(self.defender, cursor, ["escalation.raised"])[0], 15)[-1]["data"]
        except TimeoutError:
            esc = None
        if esc:
            self.ids["escalation_reason"] = esc["reason"]
            self.timings["observed_to_escalation_ms"] = esc["observed_to_escalation_ms"]
            self.timings["local_durable_to_escalation_ms"] = esc["durable_to_escalation_ms"]
            incident = self.defender.incident(esc["incident_id"])
        else:
            # Same source within the incident idle window: the open incident
            # is revised (envelope) without a new material escalation.
            self.ids["escalation_reason"] = "none: open incident for this source reused (run on fresh state to measure escalation)"
            mine = [s for s in self.defender.incidents(self.target) if s["source_key"] == scan_obs["source"]["key"]]
            incident = self.defender.incident(max(mine, key=lambda s: s["updated_at"])["incident_id"])
        self.ids["incident"] = incident["incident_id"]
        self.check("findings.escalated_from_live_evidence", "consequence" in incident["classes"] and incident["archive"] == "local_only", f"escalation={'raised: ' + esc['reason'] if esc else 'reused open incident'} severity={incident['severity']} classes={incident['classes']}", ["E01-A04"])
        self.ids["scan_evidence"] = scan_obs["evidence_id"]
        self.timings["observed_to_local_durable_ms"] = int((parse_ts(scan_obs["durability"]["local_durable_at"]) - parse_ts(scan_obs["observed_at"])) * 1000)
        self.check("evidence.claims_separate_from_peer", scan_raw["record"]["http"]["client_identity"]["method"] == "direct" and scan_obs["durability"]["archive"] == "local_only", "", ["E01-A02"])
        feats = self.defender.features(self.target, [scan_obs["evidence_id"]])[0]
        names = {h.get("name") for h in feats["headers"]}
        self.check("features.marker_header_visible_by_name", "x-synthetic-scanner" in names and "search" in feats["path"]["route_ids"], "", ["E01-A05"])
        self.expect_denied("authz.raw_read_requires_capability", lambda: self.defender_b.raw_access(scan_obs["evidence_id"], "not granted"), "raw_read_not_granted", ["E01-A05", "E01-A07"])
        # Accepted obs-text header bytes are stored exactly (PF-12 LEAD-07),
        # sent over a raw socket because HTTP libraries normalize them.
        marker = f"opaque-{self.run_id}"
        host, port = self.profile["gateway"]["listen"].rsplit(":", 1)
        with socket.create_connection((host, int(port)), timeout=10) as conn:
            conn.sendall(b"GET /api/search?q=opaque HTTP/1.1\r\nHost: demo.example\r\nX-Fixture-Marker: " + marker.encode() + b"\r\nX-Opaque: a\xfeb\r\nConnection: close\r\n\r\n")
            while conn.recv(65536):
                pass
        opaque_obs, opaque_raw = self.wait("opaque observation", lambda: self.find_observation(marker), 20)
        oreq = opaque_raw["record"]["http"]["request"]
        exact = {(o["field"], o.get("name")): base64.b64decode(o["base64"]) for o in oreq.get("opaque_values", [])}
        self.check("capture.opaque_header_bytes_exact", exact.get(("header", "X-Opaque")) == b"a\xfeb" and oreq["headers"]["X-Opaque"] == ["a\ufffdb"] and opaque_obs["completeness"]["status"] == "complete",
                   f"opaque_values={sorted(k[1] for k in exact)} completeness={opaque_obs['completeness']['status']}", ["E01-A02"])

        # 4. Standing grant (issued once by the admin through drostctl).
        grants = self.defender.grants()
        self.check("grant.standing_grant_present", any(g["grant_id"] == self.grant["grant_id"] and g["status"] == "active" for g in grants), self.grant["grant_id"], ["E01-A06"])
        deny = {"route": {"route_id": "search"}, "headers": [{"name": "x-synthetic-scanner", "op": "present"}]}
        cite = [e for e in incident["evidence"] if e != scan_obs["evidence_id"]][-31:] + [scan_obs["evidence_id"]]
        assessment = self.defender.submit_assessment({
            "target": self.target, "incident_id": incident["incident_id"], "incident_revision": incident["revision"],
            "citations": cite, "verdict": "malicious", "confidence": "medium",
            "summary": "Deterministic qualification rule: the synthetic scanner marker on the search route is treated as hostile.",
            "agent_name": "e01-contract-client", "agent_version": "1.0.0", "idempotency_key": self.key("assess"),
        })
        self.ids["assessment"] = assessment["assessment_id"]
        self.check("assessment.recorded_as_client_claim", assessment["grant_id"] == self.grant["grant_id"] and assessment["incident_revision"] == incident["revision"], "", ["E01-A05", "E01-A06"])
        preview, req = self.action_request(deny, 600, cite, incident=incident, key_label="main")
        base = preview["baseline"]
        self.check("impact.preview_platform_computed", preview["state"] == "sufficient" and base["observations_matched"] >= 1 and not preview["protected_violations"], f"matched {base['observations_matched']} of {base['observations_considered']}, benign samples matched {preview['labeled']['benign_matched']}", ["E01-A08"])
        action = self.defender.create_action(req)
        self.ids["main_action"] = action["action_id"]
        self.check("action.authorized_without_human_approval", action["state"] == "authorized", action["state"], ["E01-A06"])
        applied = self.wait_action(self.defender, action["action_id"], {"applied", "verified"})
        verified = self.wait_action(self.defender, action["action_id"], {"verified"})
        # Latencies from the platform's own ledger timestamps (not client polling).
        authorized_at = parse_ts(verified["authorized_at"])
        self.timings["authorized_to_applied_ms"] = int((parse_ts(verified["applied"]["acked_at"]) - authorized_at) * 1000)
        self.timings["authorized_to_verified_ms"] = int((parse_ts(verified["verification"]["verified_at"]) - authorized_at) * 1000)
        self.check("action.applied_is_not_verification", applied.get("applied") is not None and verified["verification"]["method"] == "gateway_http_probe", "", ["E01-A10"])
        self.check("action.independently_verified_by_probe", all(p["passed"] for p in verified["verification"]["probes"]) and len(verified["verification"]["probes"]) == 2, "", ["E01-A09", "E01-A10"])

        # 5. Independent effect check by sending traffic.
        status, headers = self.send("/api/search?q=again", marker=f"blocked-{self.run_id}", headers={"X-Synthetic-Scanner": "1"})
        self.ids["main_policy"] = verified["policy_id"]
        self.check("enforcement.matching_denied_by_sentry", 400 <= status < 500 and headers.get("Sentry-Origin") == "sentry" and ("policy=" + verified["policy_id"]) in headers.get("Sentry-Decision", ""), f"{status} {headers.get('Sentry-Decision')}", ["E01-A09"])
        self.check("enforcement.denied_request_never_reached_upstream", self.received(f"blocked-{self.run_id}") == [], "", ["E01-A09"])
        status, _ = self.send("/api/search?q=benign-after", marker=f"benign-after-{self.run_id}")
        self.check("enforcement.benign_same_route_forwarded", status == 200 and len(self.received(f"benign-after-{self.run_id}")) == 1, "", ["E01-A09"])
        status, _ = self.send("/api/search?q=again", marker=f"blocked-xff-{self.run_id}", headers={"X-Synthetic-Scanner": "1", "X-Forwarded-For": "203.0.113.77"})
        self.check("enforcement.source_independent", status == 403 and self.received(f"blocked-xff-{self.run_id}") == [], "", ["E01-A09"])
        blocked = self.wait("denied evidence", lambda: self.find_observation(f"blocked-{self.run_id}"), 20)
        bobs, braw = blocked
        self.check("evidence.denial_recorded_as_sentry_response", bobs["http"]["response_origin"] == "sentry" and not bobs["http"]["upstream_attempted"] and bobs["http"]["disposition"] == "denied", "", ["E01-A09"])

        # 6. Negative authority and harmful in-grant cases (grant unchanged).
        _, too_long = self.action_request(deny, 901, cite, key_label="long")
        first = self.denial(lambda: self.defender.create_action(too_long))
        self.check("authz.duration_out_of_grant", first is not None and first.code == "duration_exceeded", f"{first.status} {first.code}" if first else "accepted", ["E01-A07"])
        # A denied attempt keeps its identity (PF-12 lead decision): the same
        # request under its key replays the same denial and action_id.
        denied_id = (first.body.get("details") or {}).get("action_id") if first else None
        again = self.denial(lambda: self.defender.create_action(too_long))
        self.check("idempotency.denied_attempt_replays_same_denial", denied_id is not None and again is not None and again.code == "duration_exceeded" and (again.body.get("details") or {}).get("action_id") == denied_id,
                   f"action_id {denied_id}", ["E01-A11"])
        self.expect_denied("idempotency.denied_key_rejects_changed_request", lambda: self.defender.create_action(dict(too_long, duration_seconds=300)), "idempotency_conflict", ["E01-A11"])
        _, forged = self.action_request(deny, 300, cite, key_label="forged")
        forged["grant_id"] = "gr_" + "a" * 26
        self.expect_denied("authz.forged_grant", lambda: self.defender.create_action(forged), "no_grant", ["E01-A07"])
        _, foreign = self.action_request(deny, 300, cite, key_label="foreign", client=self.defender)
        foreign["grant_id"], foreign["grant_revision"] = self.grant_b["grant_id"], self.grant_b["revision"]
        self.expect_denied("authz.other_principals_grant", lambda: self.defender.create_action(foreign), "no_grant", ["E01-A07"])
        _, uncited = self.action_request(deny, 300, cite, key_label="uncited")
        uncited["citations"] = {"evidence_ids": []}
        self.expect_denied("authz.uncited", lambda: self.defender.create_action(uncited), "schema_violation", ["E01-A07"])
        _, cross = self.action_request(deny, 300, cite, key_label="cross")
        cross["target"] = "other-web"
        self.expect_denied("authz.cross_target", lambda: self.defender.create_action(cross), "target_out_of_scope", ["E01-A07"])
        _, stale = self.action_request(deny, 300, cite, incident=dict(incident, revision=incident["revision"] + 1), key_label="stale")
        self.expect_denied("authz.stale_revision", lambda: self.defender.create_action(stale), "stale_revision", ["E01-A07"])
        self.expect_denied("authz.oversize_query", lambda: self.defender.query_observations(self.target, limit=500), "query_too_large", ["E01-A07"])
        health_status, _ = self.send("/healthz", marker=f"health-{self.run_id}")
        health = self.wait("health observation", lambda: self.find_observation(f"health-{self.run_id}"), 20)[0]
        hfeat = self.defender.features(self.target, [health["evidence_id"]])[0]
        _, protected = self.action_request({"route": {"path_handle": hfeat["path"]["handle"]}}, 300, [health["evidence_id"]], key_label="protected")
        self.expect_denied("safety.protected_target", lambda: self.defender.create_action(protected), "protected_target", ["E01-A08"])
        _, wide = self.action_request({"route": {"route_id": "search"}}, 300, cite, key_label="wide")
        self.expect_denied("safety.impact_limit", lambda: self.defender.create_action(wide), "impact_limit_exceeded", ["E01-A08"])
        _, labeled = self.action_request({"route": {"route_id": "search"}, "headers": [{"name": "user-agent", "op": "equals", "value": "synthetic-browser/1.0"}]}, 300, cite, key_label="labeled")
        self.expect_denied("safety.labeled_benign_sample", lambda: self.defender.create_action(labeled), "impact_limit_exceeded", ["E01-A08"])
        changed = dict(req, duration_seconds=300)
        self.expect_denied("idempotency.incompatible_reuse", lambda: self.defender.create_action(changed), "idempotency_conflict", ["E01-A07", "E01-A11"])
        replay = self.defender.create_action(req)
        self.check("idempotency.same_request_same_action", replay["action_id"] == action["action_id"], "", ["E01-A11"])
        self.expect_denied("ownership.cross_agent_release_refused", lambda: self.defender_b.revoke_action(action["action_id"], "not mine"), "ownership_conflict", ["E01-A13"])
        exemption = {"deny_action_id": action["action_id"], "predicate": {"headers": [{"name": "x-synthetic-allow", "op": "present"}]}}
        _, foreign_ex = self.action_request(None, 300, cite, grant=self.grant_b, client=self.defender_b, key_label="foreign-ex", exemption=exemption, typ="gateway.policy_exemption")
        self.expect_denied("ownership.cross_agent_allow_refused", lambda: self.defender_b.create_action(foreign_ex), "ownership_conflict", ["E01-A13"])
        b_actions = []
        for i in range(4):
            pred = {"route": {"route_id": "search"}, "headers": [{"name": f"x-budget-{i}", "op": "present"}]}
            _, b_req = self.action_request(pred, 300, cite, grant=self.grant_b, client=self.defender_b, key_label=f"budget{i}")
            try:
                b_actions.append(self.defender_b.create_action(b_req)["action_id"])
            except APIError as err:
                self.check("safety.concurrent_budget", i == 3 and err.code == "concurrent_action_budget_exceeded", f"attempt {i}: {err.code}", ["E01-A08"])
                break
        for aid in b_actions:
            self.defender_b.revoke_action(aid, "cleanup after budget check")
        grants_after = self.defender.grants()
        self.check("grant.unchanged_by_denials", [g["revision"] for g in grants_after if g["grant_id"] == self.grant["grant_id"]] == [self.grant["revision"]], "", ["E01-A06", "E01-A07"])

        # 7a. Authorized release by the owner.
        self.defender.revoke_action(action["action_id"], "qualification: release")
        reverted = self.wait_action(self.defender, action["action_id"], {"reverted"})
        status, _ = self.send("/api/search?q=released", marker=f"released-{self.run_id}", headers={"X-Synthetic-Scanner": "1"})
        self.check("release.traffic_restored_after_revoke", reverted["state"] == "reverted" and status == 200 and len(self.received(f"released-{self.run_id}")) == 1, "", ["E01-A12"])
        rv = self.wait("release verification", lambda: self.defender.action(action["action_id"]).get("release_verification"), 20)
        self.check("release.independently_verified", rv["state"] == "verified", rv.get("note", ""), ["E01-A12"])

        # 7b. Expiry with the defender client stopped.
        short_pred = {"route": {"route_id": "search"}, "headers": [{"name": "x-synthetic-scanner", "op": "present"}]}
        _, short_req = self.action_request(short_pred, 20, cite, key_label="short")
        short = self.defender.create_action(short_req)
        self.ids["expiring_action"] = short["action_id"]
        short = self.wait_action(self.defender, short["action_id"], {"verified"})
        expires = parse_ts(short["expires_at"])
        self.defender = None  # the defender client stops issuing requests here
        status_before, _ = self.send("/api/search?q=x", headers={"X-Synthetic-Scanner": "1"})
        time.sleep(max(0.0, expires - time.time() - 0.2))
        first_pass = None
        deadline = expires + 10.0
        while time.time() < deadline:
            status, _ = self.send("/api/search?q=x", headers={"X-Synthetic-Scanner": "1"})
            if status == 200:
                first_pass = time.time()
                break
            time.sleep(0.1)
        self.timings["expiry_lag_ms"] = int((first_pass - expires) * 1000) if first_pass else None
        self.check("expiry.enforced_without_client", status_before == 403 and first_pass is not None, f"lag {self.timings['expiry_lag_ms']} ms", ["E01-A12"])
        expired = self.wait_action(self.reader, short["action_id"], {"expired"}, 20)
        self.check("expiry.recorded_in_ledger", expired["state"] == "expired" and expired.get("ended_at"), "", ["E01-A12"])

        # 8. Restart and stable identity.
        before = {
            "scan": self.reader.observation(self.ids["scan_evidence"]),
            "main": self.reader.action(self.ids["main_action"]),
            "incident": self.reader.incident(self.ids["incident"]),
        }
        pids_before = self.pids()
        t_restart = time.time()
        subprocess.run([self.drostctl, "local", "restart", "-profile", self.profile_path], check=True, capture_output=True)
        self.timings["restart_s"] = round(time.time() - t_restart, 2)
        pids_after = self.pids()
        self.check("restart.all_components_replaced", set(pids_before) == {"platform", "fixture", "gateway"} and all(pids_before[n] != pids_after.get(n) for n in pids_before), "platform, fixture and gateway restarted", ["E01-A14"])
        after = {
            "scan": self.reader.observation(self.ids["scan_evidence"]),
            "main": self.reader.action(self.ids["main_action"]),
            "incident": self.reader.incident(self.ids["incident"]),
        }
        self.check("restart.evidence_identity_stable", before["scan"]["evidence_id"] == after["scan"]["evidence_id"] and before["scan"]["journal_sequence"] == after["scan"]["journal_sequence"], "", ["E01-A11", "E01-A14"])
        self.check("restart.action_identity_stable", before["main"]["action_id"] == after["main"]["action_id"] and after["main"]["state"] == "reverted" and before["main"]["policy_id"] == after["main"]["policy_id"], "", ["E01-A11"])
        self.check("restart.incident_revision_stable", before["incident"]["digest"] == after["incident"]["digest"], "", ["E01-A04", "E01-A11"])
        status, _ = self.send("/api/search?q=after-restart", marker=f"after-restart-{self.run_id}", headers={"X-Synthetic-Scanner": "1"})
        self.check("restart.legitimate_traffic_restored", status == 200 and len(self.received(f"after-restart-{self.run_id}")) == 1, "no controls active after release and expiry", ["E01-A12", "E01-A14"])
        self.measure_burst(100)
        self.timings["scenario_s"] = round(time.time() - t_start, 2)
        return {
            "format": "drost.sentry.e01-scenario-report.v1",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "client": "clients/python deterministic contract client (no model, provider or reasoning code)",
            "target": self.target,
            "passed": all(c["passed"] for c in self.checks),
            "checks": self.checks,
            "timings": self.timings,
            "identifiers": self.ids,
        }


TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$")


def parse_ts(value):
    """RFC 3339 (fractional seconds of any length, 'Z' or offset) to epoch seconds."""
    m = TS_RE.match(value)
    if not m:
        raise ValueError("not an RFC 3339 timestamp: " + value)
    base, frac, tz = m.groups()
    tz = "+00:00" if tz == "Z" else tz
    dt = datetime.fromisoformat(base + "." + ((frac or "") + "000000")[:6] + tz)
    return dt.timestamp()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True)
    ap.add_argument("--drostctl", required=True)
    ap.add_argument("--report", help="write the sanitized JSON report here")
    args = ap.parse_args()
    scenario = Scenario(args.profile, args.drostctl)
    try:
        report = scenario.run()
    except Exception as exc:  # report what passed so far, then fail
        scenario.check("scenario.completed", False, f"{type(exc).__name__}: {exc}")
        report = {"format": "drost.sentry.e01-scenario-report.v1", "passed": False, "checks": scenario.checks, "timings": scenario.timings, "identifiers": scenario.ids}
    text = json.dumps(report, indent=2)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
