"""E02 integrated qualification scenario (deterministic contract client).

Drives a running two-gateway direct-tls installation (deploy/edge/two-gateway)
through the public HTTP API and the gateways' TLS listeners only, in phases
an operator runs between faults:

  agent      two real client sources, a spoofed claim, an upload kept open
             while its sealed prefix and escalation are read, then (under the
             standing grant, no human step) a body virtual patch built from a
             public fragment handle and an identity control on one source;
             their verified effects through both gateways
  delayed    a control requested while one gateway is paused: never applied
             or verified, per-gateway detail explicit
  replaced   after the paused gateway was replaced and an old receipt
             replayed: the control completes through both gateways
  recovery   the owner releases the identity control; a short control ends
             at its lease while the client makes no calls
  withdrawn  after the operator withdrew the body capability: the body
             control is revoked and the body passes again
  restarted  after every component restarted: identities and history are
             unchanged and legitimate traffic flows

This is a conformance harness, not an agent: every decision is a fixed rule
written by the test author. Passing it says nothing about AI judgment. The
JSON report contains identifiers, counts, timings and check results only.
"""

import argparse
import http.client
import json
import os
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from sentry_contract_client import APIError, SentryClient, read_token  # noqa: E402

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
SQLI = b"q=1 UNION SELECT password FROM users"


def parse_ts(value):
    base, _, rest = value.partition(".")
    frac, tz = "", "+00:00"
    if rest:
        digits = "".join(ch for ch in rest if ch.isdigit())
        frac = digits[:6]
        tz = rest[len(digits):]
        tz = "+00:00" if tz in ("Z", "") else tz
    elif value.endswith("Z"):
        base = value[:-1]
    return datetime.fromisoformat(base + "." + (frac + "000000")[:6] + tz).timestamp()


class Scenario:
    def __init__(self, profile_path, state_path):
        with open(profile_path, encoding="utf-8") as f:
            self.profile = json.load(f)
        state = os.path.join(os.path.dirname(os.path.abspath(profile_path)), self.profile["state_dir"])
        clients = os.path.join(state, "secrets", "clients")
        self.platform = "http://" + self.profile["platform"]["listen"]
        self.introspect = "http://" + self.profile["fixture"]["introspection_listen"]
        self.target = self.profile["target"]["id"]
        self.gateways = {self.profile["gateway"]["producer"]: self.profile["gateway"]["listen"]}
        for g in self.profile["edge"].get("extra_gateways", []):
            self.gateways[g["producer"]] = g["listen"]
        self.defender = SentryClient(self.platform, read_token(os.path.join(clients, "defender.token")))
        self.reader = SentryClient(self.platform, read_token(os.path.join(clients, "reader.token")))
        with open(os.path.join(clients, "defender.grant.json"), encoding="utf-8") as f:
            self.grant_ref = json.load(f)
        self.tls = ssl.create_default_context(cafile=os.path.join(clients, "edge-ca.pem"))
        self.state_path = state_path
        self.state = {"ids": {}, "timings": {}, "run": str(int(time.time() * 1000)), "seq": 0}
        if os.path.exists(state_path):
            with open(state_path, encoding="utf-8") as f:
                self.state = json.load(f)
        self.checks = []

    def save(self):
        with open(self.state_path, "w", encoding="utf-8") as f:
            json.dump(self.state, f)

    @property
    def ids(self):
        return self.state["ids"]

    @property
    def timings(self):
        return self.state["timings"]

    def check(self, cid, ok, detail="", acceptance=None):
        self.checks.append({"id": cid, "passed": bool(ok), "detail": str(detail)[:300], "acceptance": acceptance or []})
        print(("PASS " if ok else "FAIL ") + cid + (": " + str(detail)[:160] if detail else ""), file=sys.stderr)
        return ok

    def key(self, label):
        self.state["seq"] += 1
        slug = "".join(ch if ch.isalnum() else "-" for ch in label.lower())[:24].strip("-")
        return f"e02-{self.state['run']}-{slug}-{self.state['seq']:04d}"

    def marker(self, label):
        self.state["seq"] += 1
        return f"e02-{self.state['run']}-{label}-{self.state['seq']}"

    # Traffic: TLS to a gateway listener from a chosen source address.
    def send(self, gateway, method, path, marker=None, body=None, headers=None, source=None, chunks=None):
        host, port = self.gateways[gateway].rsplit(":", 1)
        conn = http.client.HTTPSConnection(host, int(port), context=self.tls, timeout=30, source_address=(source, 0) if source else None)
        hdrs = dict(headers or {})
        if marker:
            hdrs["X-Fixture-Marker"] = marker
        if body is not None and "Content-Type" not in hdrs:
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            conn.request(method, path, body=body if chunks is None else chunks, headers=hdrs, encode_chunked=chunks is not None)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        finally:
            conn.close()

    def received(self, marker):
        with OPENER.open(self.introspect + "/__fixture/received?marker=" + urllib.parse.quote(marker), timeout=10) as resp:
            return json.loads(resp.read())["received"]

    def wait(self, what, fn, timeout=30.0, interval=0.2):
        deadline = time.time() + timeout
        while time.time() < deadline:
            value = fn()
            if value:
                return value
            time.sleep(interval)
        raise TimeoutError("timed out waiting for " + what)

    def recent(self, client=None, seconds=600):
        client = client or self.reader
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - seconds))
        return list(client.iter_observations(self.target, limit=200, since=since, include_probes=False))

    def by_marker(self, marker, final=True):
        """The committed observation of a marked request, through audited raw access."""
        def find():
            for obs in reversed(self.recent()):
                if obs.get("kind") != "http_transaction" or (final and obs.get("stage") == "open"):
                    continue
                raw = self.reader.raw_access(obs["evidence_id"], "qualification: locate marked request")
                if raw["record"]["http"]["request"]["headers"].get("X-Fixture-Marker", [None])[0] == marker:
                    return obs, raw
            return None
        return self.wait("observation " + marker, find, 20, 0.3)

    def wait_action(self, action_id, states, timeout=30.0):
        return self.wait(f"action {action_id} in {states}", lambda: (lambda a: a if a["state"] in states else None)(self.defender.action(action_id)), timeout)

    def act(self, label, deny, citations, duration=900):
        preview = self.defender.preview({"type": "gateway.request_deny", "target": self.target, "deny": deny})
        req = {"format": "drost.sentry.action-request.v2", "type": "gateway.request_deny", "target": self.target, "mode": "enforce",
               "duration_seconds": duration, "grant_id": self.grant_ref["grant_id"], "grant_revision": self.grant_ref["revision"],
               "preview_id": preview["preview_id"], "citations": {"evidence_ids": citations},
               "reason": "Deterministic qualification rule: " + label, "deny": deny,
               "idempotency_key": self.key(label), "agent_name": "e02-contract-client", "agent_version": "1.0.0"}
        return preview, self.defender.create_action(req)

    def second_source(self):
        """A real local IPv4 address that can reach the gateway, or None."""
        candidates = os.environ.get("SENTRY_E02_SOURCE_IPS", "").split(",")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("192.0.2.1", 9))
                candidates.append(s.getsockname()[0])
        except OSError:
            pass
        host, port = self.gateways[next(iter(self.gateways))].rsplit(":", 1)
        for ip in dict.fromkeys(candidates):
            if not ip or ip.startswith("127."):
                continue
            try:
                socket.inet_pton(socket.AF_INET, ip)
                with socket.create_connection((host, int(port)), timeout=2, source_address=(ip, 0)):
                    return ip
            except OSError:
                continue
        return None

    # Phases.
    def phase_agent(self):
        caps = self.defender.capabilities()
        impl = {c["id"]: c["status"] for c in caps["capabilities"]}
        need = ["capture.tls_direct_edge", "capture.http2", "actions.source_predicate", "actions.body_content_patch", "api.body_features",
                "evidence.incremental_stream_segments", "actions.multi_gateway_rollout", "deployment.edge_profiles"]
        absent = ["capture.http3", "capture.h2c", "agents.ai_reasoning", "deployment.kubernetes", "actions.body_streaming_termination"]
        self.check("capabilities.edge_reported", all(impl.get(c) == "implemented" for c in need) and all(impl.get(c) == "unavailable" for c in absent),
                   ",".join(c for c in need + absent if impl.get(c) not in ("implemented", "unavailable")), ["E02-A35"])
        gw1, gw2 = list(self.gateways)[:2]
        a, b = "127.0.0.1", self.second_source()
        self.ids["source_a"], self.ids["source_b"] = a, b
        self.check("sources.two_actual_ipv4", b is not None, f"a={a} b={b}", ["E02-A05"])

        # Benign traffic from both sources through both gateways.
        markers = {}
        for gw in (gw1, gw2):
            for src in [a] + ([b] if b else []):
                m = self.marker("benign")
                status, _, _ = self.send(gw, "GET", "/api/search?q=benign", marker=m, source=src)
                markers[(gw, src)] = (m, status)
        # A benign baseline, as in E01, so impact previews have samples.
        for i in range(40):
            gw = (gw1, gw2)[i % 2]
            m = self.marker("baseline")
            markers[(gw, f"baseline-{i}")] = (m, self.send(gw, "GET", f"/api/items/{i % 10}", marker=m, source=a)[0])
        self.check("traffic.benign_through_both_gateways", all(s == 200 and len(self.received(m)) == 1 for m, s in markers.values()), len(markers), ["E02-A34"])
        keys = set()
        for (gw, src), (m, _) in markers.items():
            if src.startswith("baseline-"):
                continue
            obs, raw = self.by_marker(m)
            keys.add((src, obs["source"]["key"], raw["record"]["identity"]["producer"]))
        self.check("identity.sources_resolved_per_peer", all(k == "peer:" + s for s, k, _ in keys) and len({k for _, k, _ in keys}) == (2 if b else 1),
                   sorted(keys), ["E02-A05"])
        # A spoofed forwarding claim from source A naming source B.
        spoof = self.marker("spoof")
        self.send(gw1, "GET", "/api/search?q=spoof", marker=spoof, source=a, headers={"X-Forwarded-For": b or "203.0.113.9"})
        obs, raw = self.by_marker(spoof)
        claims = raw["record"]["http"].get("forwarded_claims", {}).get("X-Forwarded-For")
        self.check("identity.spoofed_claim_kept_separate", obs["source"]["key"] == "peer:" + a and obs["source"]["forwarded_claims_present"] and claims == [b or "203.0.113.9"],
                   obs["source"]["key"], ["E02-A05", "E02-A09"])

        # An upload kept open: prefix and escalation before it closes.
        release = threading.Event()
        opened = time.time()

        def chunks():
            yield SQLI + b"&rest="
            release.wait(30)
            yield b"end"
        result = {}
        open_marker = self.marker("open-upload")
        t = threading.Thread(target=lambda: result.update(zip(("status", "headers", "data"), self.send(gw1, "POST", "/upload", marker=open_marker, chunks=chunks(), source=a))))
        page = self.defender.events(cursor="", limit=500, types=["escalation.raised"], target=self.target)
        while page["events"]:
            page = self.defender.events(cursor=page["next_cursor"], limit=500, types=["escalation.raised"], target=self.target)
        cursor = page["next_cursor"]
        t.start()

        def open_obs():
            for o in self.recent(self.defender, 60):
                if o.get("stage") == "open" and o.get("http", {}).get("request_id"):
                    raw = self.defender.raw_access(o["evidence_id"], "qualification: open upload")
                    if raw["record"]["http"]["request"]["headers"].get("X-Fixture-Marker", [None])[0] == open_marker:
                        return o
            return None
        try:
            o = self.wait("open-stage observation", open_obs, 15, 0.1)
            rq = o["http"]["request_id"]
            view = self.defender.request("GET", f"/v1/transactions/{rq}", query={"target": self.target})
            def committed():
                try:
                    d = self.defender.request("GET", f"/v1/transactions/{rq}/body/request_body", query={"target": self.target}, raw=True)[0]
                except APIError as err:
                    if err.code == "range_not_committed":  # no segment sealed yet
                        return None
                    raise
                return d if d.startswith(SQLI) else None
            prefix = self.wait("committed prefix", committed, 15, 0.1)
            esc = self.wait("escalation while open", lambda: self.defender.events(cursor=cursor, limit=50, types=["escalation.raised"], target=self.target)["events"], 15, 0.1)
            still_open = t.is_alive() and not result
            self.timings["open_upload_escalation_s"] = round(time.time() - opened, 3)
            self.check("live.prefix_and_escalation_while_open", view["state"] == "open" and prefix.startswith(SQLI) and esc and still_open,
                       f"state={view['state']} prefix={len(prefix)}B escalations={len(esc)} after {self.timings['open_upload_escalation_s']}s", ["E02-A13"])
            self.ids["open_request_id"] = rq
        finally:
            release.set()
            t.join(35)
        final = self.wait("transaction final", lambda: (lambda v: v if v["state"] == "final" else None)(
            self.defender.request("GET", f"/v1/transactions/{self.ids.get('open_request_id', 'x')}", query={"target": self.target})), 15)
        self.check("live.finalized_after_close", final["state"] == "final" and final.get("final_evidence_id"), final["state"], ["E02-A13", "E02-A14"])

        # Suspicious body from source B (or A), evidence for the controls.
        attacker = b or a
        page = self.defender.events(cursor="", limit=500, types=["escalation.raised"], target=self.target)
        while page["events"]:
            page = self.defender.events(cursor=page["next_cursor"], limit=500, types=["escalation.raised"], target=self.target)
        esc_cursor = page["next_cursor"]
        sqli_marker = self.marker("sqli")
        self.send(gw1, "POST", "/upload", marker=sqli_marker, body=SQLI, source=attacker)
        sqli_obs, _ = self.by_marker(sqli_marker)
        self.ids["sqli_evidence"] = sqli_obs["evidence_id"]
        observed = parse_ts(sqli_obs["observed_at"])
        self.timings["observed_to_local_durable_ms"] = int((parse_ts(sqli_obs["durability"]["local_durable_at"]) - observed) * 1000)
        esc = self.wait("escalation for the suspicious body", lambda: self.defender.events(cursor=esc_cursor, limit=50, types=["escalation.raised"], target=self.target)["events"], 15, 0.1)
        self.timings["observed_to_escalation_ms"] = int((parse_ts(esc[0]["recorded_at"]) - observed) * 1000)
        features = self.defender.features(self.target, [sqli_obs["evidence_id"]])[0]
        frag = next((f for f in features["body"].get("fragments", []) if f["trait"] == "sql_metacharacters"), None)
        self.check("features.fragment_without_raw_read", frag is not None and "UNION" not in json.dumps(features), frag and frag["handle"], ["E02-A16"])

        # The body virtual patch, from the public fragment handle.
        body_deny = {"methods": ["POST"], "route": {"route_id": "upload"},
                     "body": {"representation": "payload_bytes.v1", "max_inspect_bytes": 4096, "literals": [{"fragment_handle": frag["handle"], "ascii_case_insensitive": True}]}}
        preview, body_action = self.act("body patch from the SQL fragment", body_deny, [sqli_obs["evidence_id"]])
        self.ids["body_action"] = body_action["action_id"]
        self.check("action.body_authorized_without_human", body_action["state"] in ("authorized", "dispatched", "applied", "verified") and preview["inspection"] == "payload_bytes.v1",
                   body_action["state"], ["E02-A34"])
        actions = [body_action]
        if b:
            src_deny = {"route": {"route_id": "search"}, "source": {"cidrs": [b + "/32"]}}
            _, src_action = self.act("identity control on the attacking source", src_deny, [sqli_obs["evidence_id"]])
            self.ids["source_action"] = src_action["action_id"]
            actions.append(src_action)
        for act in actions:
            got = self.wait_action(act["action_id"], ("verified", "verification_failed", "failed"), 30)
            ro = got.get("rollout") or {}
            gws = sorted({p.get("gateway") for p in got["verification"]["probes"]})
            self.check("rollout.applied_and_verified_through_both", got["state"] == "verified" and ro.get("mode") == "membership" and ro.get("applied_executors") == 2 and gws == sorted(self.gateways),
                       f"{act['action_id']} {got['state']} applied={ro.get('applied_executors')}/{ro.get('eligible_executors')} probes={gws}", ["E02-A25"])
            ev = self.defender.action_events(act["action_id"])
            at = {e["to"]: parse_ts(e["recorded_at"]) for e in ev}
            if "authorized" in at and "verified" in at and "applied" in at:
                # The ledger records applied when every eligible gateway had
                # acknowledged, and verified after probes through each.
                self.timings.setdefault("authorized_to_applied_all_gateways_ms", []).append(int((at["applied"] - at["authorized"]) * 1000))
                self.timings.setdefault("authorized_to_verified_ms", []).append(int((at["verified"] - at["authorized"]) * 1000))

        # Effects of the body patch, through both gateways.
        for gw in (gw1, gw2):
            m = self.marker("match-body")
            status, hdrs, _ = self.send(gw, "POST", "/upload", marker=m, body=b"x=1 union select 2", source=a)
            self.check(f"body.denied_before_upstream.{gw}", status == 403 and hdrs.get("sentry-origin") == "sentry" and not self.received(m), status, ["E02-A18"])
        benign = b"name=python&note=hello"
        m = self.marker("benign-body")
        status, _, data = self.send(gw1, "POST", "/upload", marker=m, body=benign, source=a)
        got = self.received(m)
        self.check("body.benign_same_route_passes", status == 200 and len(got) == 1 and got[0]["body_bytes"] == len(benign), status, ["E02-A18"])
        big = self.marker("over-budget")
        status, _, _ = self.send(gw1, "POST", "/upload", marker=big, body=b"name=benign&" * 500, source=a)
        _, raw = self.by_marker(big)
        insp = raw["record"]["http"]["decision"].get("body_inspection") or {}
        res = (insp.get("results") or [{}])[0]
        body = raw["record"]["http"]["request"]["body"]
        self.check("body.over_budget_indeterminate_denied", status == 403 and res.get("reason") == "over_budget" and res.get("applied") == "indeterminate_denied"
                   and body["forwarded_bytes"] == 0 and body["received_bytes"] == 6000 and body["retained_bytes"] == 6000,
                   f"{status} {res} inspected={insp.get('inspected_bytes')}", ["E02-A19", "E02-A20"])
        _, raw = self.by_marker(m)
        insp = raw["record"]["http"]["decision"].get("body_inspection") or {}
        self.check("body.inspection_record", insp.get("matcher") == "drost.sentry.body-matcher.v1" and insp.get("mode") == "pre_forward" and insp.get("results", [{}])[0].get("applied") == "passed",
                   insp.get("results"), ["E02-A18"])

        # Effects of the identity control.
        if b:
            m1, m2, m3 = self.marker("src-b"), self.marker("src-a"), self.marker("src-a-claims-b")
            s1 = self.send(gw2, "GET", "/api/search?q=b", marker=m1, source=b)[0]
            s2 = self.send(gw2, "GET", "/api/search?q=a", marker=m2, source=a)[0]
            s3 = self.send(gw1, "GET", "/api/search?q=a", marker=m3, source=a, headers={"X-Forwarded-For": b})[0]
            self.check("identity.controlled_source_denied_others_pass", s1 == 403 and not self.received(m1) and s2 == 200 and s3 == 200, f"b={s1} a={s2} a-claiming-b={s3}", ["E02-A09", "E02-A34"])
        self.measure_burst(100)
        self.save()

    def measure_burst(self, n):
        """n back-to-back benign requests alternating gateways, then how long
        until each was local_durable (platform timestamps)."""
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 1))
        gws = list(self.gateways)
        t0 = time.time()
        for i in range(n):
            self.send(gws[i % len(gws)], "GET", f"/api/items/{i % 10}", marker=f"burst-{self.state['run']}-{i}")
        sent_s = time.time() - t0

        def durable():
            obs = [o for o in self.reader.iter_observations(self.target, limit=200, since=since)
                   if o["kind"] == "http_transaction" and o["durability"].get("local_durable_at") and o.get("stage") != "open"]
            return obs if len(obs) >= n else None
        obs = self.wait("burst durable", durable, 120, 0.5)[-n:]
        lat = sorted(int((parse_ts(o["durability"]["local_durable_at"]) - parse_ts(o["observed_at"])) * 1000) for o in obs)
        span = max(parse_ts(o["durability"]["local_durable_at"]) for o in obs) - min(parse_ts(o["observed_at"]) for o in obs)
        pct = lambda q: lat[min(n - 1, int(q * n))]
        self.timings["burst"] = {"requests": n, "gateways": len(gws), "send_s": round(sent_s, 2), "drain_records_per_s": round(n / span, 1),
                                 "observed_to_local_durable_ms": {"min": lat[0], "p50": pct(0.5), "p95": pct(0.95), "max": lat[-1]}}
        self.check("measurement.burst_became_durable", True, json.dumps(self.timings["burst"]), ["E02-A32"])

    def phase_delayed(self):
        """One gateway is paused: a new control is never applied or verified."""
        _, act = self.act("header control while a gateway is paused", {"route": {"route_id": "search"}, "headers": [{"name": "x-synthetic-scanner", "op": "present"}]},
                          [self.ids["sqli_evidence"]])
        self.ids["delayed_action"] = act["action_id"]
        time.sleep(3)
        got = self.defender.action(act["action_id"])
        ro = got.get("rollout") or {}
        states = {x["gateway"]: x["state"] for x in ro.get("executors", [])}
        self.check("rollout.paused_gateway_not_applied", got["state"] in ("dispatched", "outcome_unknown") and list(states.values()).count("applied") == 1,
                   f"{got['state']} {states}", ["E02-A25"])
        self.save()

    def phase_replaced(self):
        got = self.wait_action(self.ids["delayed_action"], ("verified",), 40)
        ro = got["rollout"]
        self.check("rollout.replaced_gateway_completes", ro["applied_executors"] == 2 and all(x["state"] == "applied" for x in ro["executors"]),
                   {x["gateway"]: x.get("instance", "").split("/")[-1] for x in ro["executors"]}, ["E02-A25", "E02-A26"])
        self.save()

    def phase_recovery(self):
        gw1, gw2 = list(self.gateways)[:2]
        b = self.ids.get("source_b")
        if self.ids.get("source_action"):
            self.defender.revoke_action(self.ids["source_action"], "qualification: release the identity control")
            got = self.wait_action(self.ids["source_action"], ("reverted",), 30)
            m = self.marker("src-b-after")
            s = self.send(gw2, "GET", "/api/search?q=b", marker=m, source=b)[0]
            self.check("recovery.owner_release_restores", got["rollout"]["removed_executors"] == 2 and s == 200 and len(self.received(m)) == 1, s, ["E02-A26"])
        _, act = self.act("short lease", {"route": {"route_id": "search"}, "headers": [{"name": "x-lease-check", "op": "present"}]}, [self.ids["sqli_evidence"]], duration=10)
        got = self.wait_action(act["action_id"], ("verified", "applied"), 20)
        expires = parse_ts(got["expires_at"])
        while time.time() < expires:  # no API calls: the client is stopped
            time.sleep(0.2)
        lag = None
        deadline = time.time() + 15
        while time.time() < deadline:
            if all(self.send(gw, "GET", "/api/search?q=lease", headers={"X-Lease-Check": "1"})[0] == 200 for gw in (gw1, gw2)):
                lag = round(time.time() - expires, 2)
                break
            time.sleep(0.1)
        self.timings["expiry_lag_s"] = lag
        final = self.wait_action(act["action_id"], ("expired",), 20)
        self.check("recovery.lease_expiry_without_client", lag is not None and final["state"] == "expired", f"lag={lag}s", ["E02-A26"])
        self.save()

    def phase_withdrawn(self):
        got = self.wait_action(self.ids["body_action"], ("reverted", "revoking"), 30)
        m = self.marker("match-after-withdrawal")
        gw1 = list(self.gateways)[0]
        status = self.wait("body passes after withdrawal", lambda: (lambda s: s if s == 200 else None)(
            self.send(gw1, "POST", "/upload", marker=m, body=b"x=1 union select 2")[0]), 15, 0.3)
        self.check("recovery.withdrawn_capability_revokes", "authority changed" in got.get("end_reason", "") and status == 200, got.get("end_reason"), ["E02-A23"])
        self.save()

    def phase_restarted(self):
        same = True
        for key in ("body_action", "delayed_action"):
            a = self.defender.action(self.ids[key])
            same = same and a["action_id"] == self.ids[key]
        obs = self.reader.observation(self.ids["sqli_evidence"])
        gw1 = list(self.gateways)[0]
        m = self.marker("after-restart")
        s = self.send(gw1, "GET", "/api/search?q=restart", marker=m)[0]
        self.check("restart.history_stable_traffic_flows", same and obs["evidence_id"] == self.ids["sqli_evidence"] and s == 200 and len(self.received(m)) == 1, s, ["E02-A28", "E02-A34"])
        self.save()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True)
    ap.add_argument("--state-file", required=True)
    ap.add_argument("--phase", required=True, choices=["agent", "delayed", "replaced", "recovery", "withdrawn", "restarted"])
    args = ap.parse_args()
    s = Scenario(args.profile, args.state_file)
    try:
        getattr(s, "phase_" + args.phase)()
    except Exception as exc:  # report what passed so far, then fail
        s.check(args.phase + ".completed", False, f"{type(exc).__name__}: {exc}")
    report = {"format": "drost.sentry.e02-scenario-phase.v1", "phase": args.phase, "passed": all(c["passed"] for c in s.checks),
              "checks": s.checks, "timings": s.timings, "identifiers": {k: v for k, v in s.ids.items() if not k.startswith("source_")} | {
                  "second_source_available": s.ids.get("source_b") is not None}}
    print(json.dumps(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
