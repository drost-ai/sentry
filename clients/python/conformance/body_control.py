"""Black-box body request-shape control check (E02 EC-08/EC-09).

Uses only the public HTTP API and the gateway's public listener: discovers
the body clause language from capabilities, finds a SQL-metacharacter body
fragment handle in the projected request features of recent uploads (no raw
body read), previews and requests a pre-forward body deny built from that
handle under its standing grant, waits for independent verification, then
sends a matching and a benign body through the gateway.

This is a conformance harness, not an agent: every choice is a fixed rule.
The JSON report holds identifiers and check results only, never body bytes.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from sentry_contract_client import APIError, SentryClient, read_token  # noqa: E402

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def send(gateway, path, body, marker):
    req = urllib.request.Request(gateway + path, data=body, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded", "X-Fixture-Marker": marker})
    try:
        with OPENER.open(req, timeout=30) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--gateway", required=True)
    ap.add_argument("--token-file", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--route", required=True, help="route ID of the upload path")
    ap.add_argument("--path", required=True, help="the route's path on the gateway")
    ap.add_argument("--run-id", required=True)
    args = ap.parse_args()

    checks = []

    def check(name, ok, detail=""):
        checks.append({"check": name, "passed": bool(ok), "detail": str(detail)[:200]})
        return ok

    client = SentryClient(args.base, read_token(args.token_file))
    caps = client.capabilities()
    status = {c["id"]: c["status"] for c in caps["capabilities"]}
    deny_cap = next(a for a in caps["actions"] if a["type"] == "gateway.request_deny")
    body_cap = deny_cap.get("body") or {}
    check("capabilities", status.get("actions.body_content_patch") == "implemented" and status.get("api.body_features") == "implemented"
          and "body" in deny_cap["match_fields"] and deny_cap["clause_capabilities"].get("body") == "action.predicate.body"
          and "payload_bytes.v1" in body_cap.get("representations", []), body_cap.get("matcher"))

    grant = next(g for g in client.grants() if "action.predicate.body" in g["capabilities"] and args.target in g["targets"])
    limit = min(4096, grant["constraints"]["max_body_inspect_bytes"], body_cap["max_inspect_bytes"])

    # Fixed rule: the most recent POST to the route whose body tripped the
    # SQL detector; its first SQL fragment handle becomes the literal.
    cited, handle = None, None
    for obs in client.iter_observations(args.target, methods=["POST"], route_ids=[args.route]):
        feats = client.features(args.target, [obs["evidence_id"]])
        for frag in feats[0]["body"].get("fragments", []):
            if frag["trait"] == "sql_metacharacters":
                cited, handle = obs["evidence_id"], frag["handle"]
    check("fragment_from_features", handle is not None, cited)
    if handle is None:
        print(json.dumps({"passed": False, "checks": checks}))
        return 1

    deny = {"methods": ["POST"], "route": {"route_id": args.route},
            "body": {"representation": "payload_bytes.v1", "max_inspect_bytes": limit,
                     "literals": [{"fragment_handle": handle, "ascii_case_insensitive": True}]}}
    preview = client.preview({"type": "gateway.request_deny", "target": args.target, "deny": deny})
    base = preview["baseline"]
    check("preview", preview["inspection"] == "payload_bytes.v1" and base.get("bodies_inspected", 0) > 0 and base["observations_matched"] >= 1,
          f'{preview["state"]} matched={base["observations_matched"]} inspected={base.get("bodies_inspected", 0)}')

    action = client.create_action({
        "format": "drost.sentry.action-request.v2", "type": "gateway.request_deny", "target": args.target, "mode": "enforce",
        "duration_seconds": 600, "grant_id": grant["grant_id"], "grant_revision": grant["revision"], "preview_id": preview["preview_id"],
        "citations": {"evidence_ids": [cited]}, "reason": "conformance: body fragment control", "deny": deny,
        "idempotency_key": "py-body-" + args.run_id, "agent_name": "python-conformance", "agent_version": "1"})
    deadline = time.time() + 30
    state = action["state"]
    while state not in ("verified", "verification_failed", "denied", "failed") and time.time() < deadline:
        time.sleep(0.2)
        state = client.action(action["action_id"])["state"]
    check("verified", state == "verified", state)

    code, headers, _ = send(args.gateway, args.path, b"x=1 union select 2", "py-match-" + args.run_id)
    check("matching_body_denied", code == 403 and headers.get("Sentry-Origin") == "sentry", code)
    benign = b"name=python&note=hello"
    code, _, data = send(args.gateway, args.path, benign, "py-benign-" + args.run_id)
    try:
        echoed = json.loads(data)
    except ValueError:
        echoed = {}
    check("benign_body_passes", code == 200 and echoed.get("bytes") == len(benign), code)

    try:
        client.preview({"type": "gateway.request_deny", "target": args.target,
                        "deny": dict(deny, body=dict(deny["body"], max_inspect_bytes=body_cap["max_inspect_bytes"] + 1))})
        check("bounds_refused", False, "accepted")
    except APIError as err:
        check("bounds_refused", err.status in (400, 403), err.code)

    passed = all(c["passed"] for c in checks)
    print(json.dumps({"passed": passed, "checks": checks, "action_id": action["action_id"], "policy_id": action.get("policy_id")}))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
