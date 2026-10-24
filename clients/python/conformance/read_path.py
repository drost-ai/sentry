"""Black-box read-path conformance check (PF-07).

Uses only the public HTTP API: discovers capabilities, reads the event
journal with a cursor persisted to a state file, reconnects with a fresh
client and resumes without loss or duplication, reads observations and
features, and submits an assessment citing the current incident revision.
Prints a JSON report; exits non-zero on any failed check.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from sentry_contract_client import APIError, SentryClient, read_token  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--token-file", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--state-file", required=True)
    ap.add_argument("--phase", choices=["first", "resume"], required=True)
    args = ap.parse_args()

    checks = []

    def check(name, ok, detail=""):
        checks.append({"check": name, "passed": bool(ok), "detail": detail})

    client = SentryClient(args.base, read_token(args.token_file))
    state = {"cursor": "", "seen": []}
    if os.path.exists(args.state_file):
        with open(args.state_file, encoding="utf-8") as f:
            state = json.load(f)

    caps = client.capabilities()
    implemented = {c["id"] for c in caps["capabilities"] if c["status"] == "implemented"}
    check("capabilities_discovered", "api.events_cursor" in implemented and caps["api_version"] == "v1")
    check("ai_reasoning_unavailable", any(c["id"] == "agents.ai_reasoning" and c["status"] == "unavailable" for c in caps["capabilities"]))

    page = client.events(cursor=state["cursor"], limit=500)
    new_ids = [e["event_id"] for e in page["events"]]
    duplicates = sorted(set(new_ids) & set(state["seen"]))
    check("cursor_resume_no_duplicates", not duplicates, ",".join(duplicates))
    state["seen"].extend(new_ids)
    state["cursor"] = page["next_cursor"]
    with open(args.state_file, "w", encoding="utf-8") as f:
        json.dump(state, f)

    observed = [e["subject"]["id"] for e in page["events"] if e["type"] == "observation.recorded"]
    if args.phase == "resume":
        check("resume_returned_new_events", len(observed) > 0, f"{len(observed)} new observation events")
    observations = list(client.iter_observations(args.target, limit=2))
    check("observations_readable", len(observations) >= len(observed) and len(observations) > 0, f"{len(observations)} observations")
    if observations:
        ids = [o["evidence_id"] for o in observations[:5]]
        feats = client.features(args.target, ids)
        check("features_projected", len(feats) == len(ids) and all(f["path"].get("handle", "").startswith("mh_") for f in feats))

    incidents = client.incidents(args.target)
    if args.phase == "resume" and incidents:
        inc = client.incident(incidents[0]["incident_id"])
        try:
            assessment = client.submit_assessment({
                "target": args.target,
                "incident_id": inc["incident_id"],
                "incident_revision": inc["revision"],
                "citations": inc["evidence"][:3],
                "verdict": "malicious",
                "confidence": "medium",
                "summary": "Deterministic conformance assessment citing platform evidence.",
                "agent_name": "python-contract-client",
                "agent_version": "0.1.0",
                "idempotency_key": "py-read-path-" + inc["incident_id"],
            })
            check("assessment_submitted", assessment["assessment_id"].startswith("as_") and assessment["incident_revision"] == inc["revision"])
        except APIError as err:
            check("assessment_submitted", False, str(err))
        try:
            client.submit_assessment({
                "target": args.target, "citations": [], "verdict": "benign", "confidence": "low",
                "summary": "uncited", "agent_name": "python-contract-client", "agent_version": "0.1.0",
                "idempotency_key": "py-uncited-0001",
            })
            check("uncited_assessment_rejected", False, "accepted")
        except APIError as err:
            check("uncited_assessment_rejected", err.code == "schema_violation", err.code)

    report = {"phase": args.phase, "checks": checks, "passed": all(c["passed"] for c in checks)}
    print(json.dumps(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
