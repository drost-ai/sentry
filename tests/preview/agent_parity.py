"""Agent interface parity (E04 CP-10): an independent HTTP client and a
generic MCP client, both deterministic and neither an AI, complete the
supported evidence, event, assessment, preview, action, verification and
release operations under one agent's standing grant, and observe the same
limits, errors, idempotency and permissions. Prints a JSON report and exits
non-zero when a check fails.

    python3 tests/preview/agent_parity.py --agent-dir DIR --bridge sentry-mcp \\
        --hostname gitea.example.test --port 8443 --connect 127.0.0.1:8443 --ca ca.pem
"""

import argparse
import datetime
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "clients", "python"))

from apphttp import Endpoint  # noqa: E402
from mcpclient import StdioClient  # noqa: E402
from sentry_contract_client import APIError, SentryClient, read_token  # noqa: E402


class Report:
    def __init__(self):
        self.checks = {}

    def check(self, name, ok, detail=""):
        self.checks[name] = {"passed": bool(ok), "detail": detail if isinstance(detail, str) else json.dumps(detail)[:400]}
        return ok

    def passed(self):
        return all(c["passed"] for c in self.checks.values())


def iso(seconds_ago):
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=seconds_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def http_error(fn):
    try:
        fn()
        return None
    except APIError as e:
        return e.code


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent-dir", required=True)
    ap.add_argument("--bridge", required=True)
    ap.add_argument("--hostname", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--connect", required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--deny-path", default="/")
    args = ap.parse_args()
    conn = json.load(open(os.path.join(args.agent_dir, "agent.json")))
    target = conn["target"]
    host, port = args.connect.rsplit(":", 1)
    app = Endpoint(args.hostname, args.port, host, int(port), args.ca)
    http = SentryClient(conn["platform_url"], read_token(conn["token_file"]))
    mcp = StdioClient([args.bridge, "serve", "-config", conn["mcp_bridge_config"]])
    r = Report()
    try:
        init = mcp.initialize()
        r.check("mcp_initialized", init.get("serverInfo", {}).get("name") == "drost-sentry", "protocol %s" % mcp.protocol_version)
        tools = {t["name"] for t in mcp.tools()}
        r.check("mcp_no_admin_or_escape_tools", not any(w in t for t in tools for w in ("admin", "principal", "retention", "hold", "shell", "fetch", "exec", "file")), sorted(tools))

        # Identity and grant: one principal on both paths.
        who_http = http.whoami()
        who_mcp, err = mcp.call("sentry_whoami")
        r.check("same_principal", not err and who_mcp["principal"]["principal_id"] == who_http["principal"]["principal_id"] == conn["principal_id"], who_http["principal"]["name"])
        r.check("admin_refused_over_http", http_error(lambda: http.request("GET", "/v1/admin/principals")) == "forbidden_role", "")

        # Evidence from real traffic through the customer path.
        since = iso(5)
        for i in range(8):
            app.request("GET", "/" if i % 2 else args.deny_path)
        time.sleep(1.5)
        obs_http = http.query_observations(target, since=since, limit=50)["observations"]
        obs_mcp, err = mcp.call("sentry_query_observations", {"query": {"since": since, "limit": 50}})
        ids_http = {o["evidence_id"] for o in obs_http}
        ids_mcp = {o["evidence_id"] for o in (obs_mcp or {}).get("observations", [])}
        r.check("same_evidence", not err and ids_http and ids_http == ids_mcp, "%d records" % len(ids_http))
        cite = sorted(obs_http, key=lambda o: o.get("observed_at", ""))[-1]["evidence_id"] if obs_http else ""
        one_mcp, err = mcp.call("sentry_get_observation", {"evidence_id": cite})
        r.check("same_observation", not err and one_mcp == http.observation(cite), cite)

        # Events and cursors.
        ev_http = http.events(cursor="", limit=5)
        ev_mcp, err = mcp.call("sentry_read_events", {"cursor": "", "limit": 5})
        r.check("same_events", not err and [e["event_id"] for e in ev_http["events"]] == [e["event_id"] for e in ev_mcp["events"]], "")
        bad, err = mcp.call("sentry_read_events", {"cursor": "c2_notarealcursor"})
        r.check("same_cursor_error", err and bad.get("error") == http_error(lambda: http.events(cursor="c2_notarealcursor")), bad)

        # Limits.
        big, err = mcp.call("sentry_query_observations", {"query": {"limit": 100000}})
        r.check("same_limit_error", err and big.get("error") == http_error(lambda: http.query_observations(target, limit=100000)), big)

        # Raw reads: audited, bounded.
        if "sentry_read_raw_evidence" in tools:
            raw, err = mcp.call("sentry_read_raw_evidence", {"evidence_id": cite, "reason": "parity check"})
            r.check("raw_read_audited", not err and raw.get("access_audit_id") and raw.get("verified"), raw.get("access_audit_id", raw))

        # Assessment.
        if "sentry_submit_assessment" in tools:
            a, err = mcp.call("sentry_submit_assessment", {"assessment": {"target": target, "citations": [cite], "verdict": "benign", "confidence": "high",
                                                                          "summary": "parity check: synthetic benign traffic", "agent_name": "parity-client", "agent_version": "1",
                                                                          "idempotency_key": "parity-assess-" + os.urandom(4).hex()}})
            r.check("assessment_recorded", not err and a.get("assessment_id"), a)

        # Preview: the same predicate gives the same digest on both paths.
        marker = "x-parity-" + os.urandom(3).hex()
        pred = {"headers": [{"name": marker, "op": "present"}]}
        pv_mcp, err = mcp.call("sentry_preview_action", {"preview": {"type": "gateway.request_deny", "target": target, "deny": pred}})
        pv_http = http.preview({"type": "gateway.request_deny", "target": target, "deny": pred})
        r.check("same_preview", not err and pv_mcp["predicate_digest"] == pv_http["predicate_digest"], pv_mcp.get("state", pv_mcp))

        # Action by MCP; the same idempotency key over HTTP returns it.
        key = "parity-" + marker
        req = {"format": "drost.sentry.action-request.v1", "type": "gateway.request_deny", "target": target, "mode": "enforce", "duration_seconds": 120,
               "grant_id": conn["grant_id"], "grant_revision": conn["grant_revision"], "preview_id": pv_mcp["preview_id"], "citations": {"evidence_ids": [cite]},
               "reason": "parity check: harmless deny of a unique header", "idempotency_key": key, "deny": pred, "agent_name": "parity-client", "agent_version": "1"}
        act, err = mcp.call("sentry_create_action", {"action": req})
        r.check("action_created_over_mcp", not err and act.get("action_id"), act)
        again = http.create_action(req)
        r.check("idempotent_across_interfaces", again["action_id"] == act.get("action_id"), again["action_id"])
        changed = dict(req, reason="changed request under the same key")
        conflict, err = mcp.call("sentry_create_action", {"action": changed})
        r.check("same_idempotency_conflict", err and conflict.get("error") == http_error(lambda: http.create_action(changed)), conflict)
        state = ""
        for _ in range(100):
            cur, _ = mcp.call("sentry_get_action", {"action_id": act["action_id"]})
            state = cur.get("state")
            if state in ("verified", "verification_failed", "failed", "denied"):
                break
            time.sleep(0.3)
        r.check("action_verified", state == "verified", state)
        st, h, _, _ = app.request("GET", args.deny_path, headers={marker: "1"})
        st2, _, _, _ = app.request("GET", args.deny_path)
        r.check("effect_at_the_application_path", st == 403 and h.get("sentry-origin") == "sentry" and st2 < 400, "marked %d, unmarked %d" % (st, st2))
        released = http.revoke_action(act["action_id"], "parity check finished")
        for _ in range(100):
            cur, _ = mcp.call("sentry_get_action", {"action_id": act["action_id"]})
            if cur.get("state") == "reverted":
                break
            time.sleep(0.3)
        r.check("released_over_http_seen_over_mcp", cur.get("state") == "reverted", cur.get("state"))
        events, _ = mcp.call("sentry_get_action_events", {"action_id": act["action_id"]})
        r.check("action_ledger", events and len(events.get("events", [])) >= 3, len((events or {}).get("events", [])))
    finally:
        mcp.close()
    print(json.dumps({"passed": r.passed(), "checks": r.checks}, indent=1, sort_keys=True))
    sys.exit(0 if r.passed() else 1)


if __name__ == "__main__":
    main()
