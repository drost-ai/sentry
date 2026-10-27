"""E03 custody qualification scenario (deterministic contract client).

Drives a running two-gateway installation with E03 custody (an archive,
separate preservation keys, a custodian, a standing local_durable grant
and a committed-only grant, on bbolt or PostgreSQL) through the public HTTP
API and the gateways' TLS listeners only, in phases an operator runs
between faults:

  custody     traffic through both gateways (two producers); a suspicious
              body escalates; while its evidence is still pending archive,
              the standing local_durable grant acts at once and the
              committed-only grant is refused; once the archive commits,
              the committed-only grant succeeds; the control is verified
              through both gateways and blocks there; an upload kept open
              is evidence while open and final after it closes; a short
              control is left to expire with no client call; raw reads are
              audited with their source
  outage      after the operator made the archive unwritable: new evidence
              stays pending, never reported lost, and stays readable
  recovered   after the operator restored it: that evidence commits and its
              history shows no loss
  retention   the custodian preserves the incident's evidence and applies a
              retention policy (raw 60 s); unpreserved evidence then answers
              evidence_expired, preserved evidence is still read (source
              preserved), a late hold is too_late, and the short control
              ended at its lease without the client
  restarted   after every component restarted: identities, custody and
              preserved reads are unchanged; the early action request
              replayed with its idempotency key returns the same action

This is a conformance harness, not an agent: every decision is a fixed rule
written by the test author. Records are found by request markers and
explicit terminal states, never by journal positions or assumed incident
revisions. The JSON report holds identifiers, counts, timings and check
results only.
"""

import argparse
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sentry_contract_client import APIError, SentryClient, read_token  # noqa: E402
from e02_scenario import SQLI, Scenario as E02Scenario, parse_ts  # noqa: E402

ACTIVE = ("authorized", "dispatched", "applied", "verified")


class Scenario(E02Scenario):
    def __init__(self, profile_path, state_path):
        super().__init__(profile_path, state_path)
        state = os.path.join(os.path.dirname(os.path.abspath(profile_path)), self.profile["state_dir"])
        clients = os.path.join(state, "secrets", "clients")
        self.defender_b = SentryClient(self.platform, read_token(os.path.join(clients, "defender-b.token")))
        with open(os.path.join(clients, "defender-b.grant.json"), encoding="utf-8") as f:
            self.grant_b = json.load(f)
        self.custodian = SentryClient(self.platform, read_token(os.path.join(clients, "custodian.token")))
        # The operator role, for the audit trail only.
        self.admin = SentryClient(self.platform, read_token(os.path.join(clients, "admin.token")))

    def marker(self, label):
        self.state["seq"] += 1
        return f"e03-{self.state['run']}-{label}-{self.state['seq']}"

    def key(self, label):
        return "e03" + super().key(label)[3:]

    def custody(self, evidence_id):
        return self.reader.request("GET", f"/v1/evidence/{evidence_id}/custody")

    def wait_custody(self, evidence_id, state, timeout=120.0):
        return self.wait(f"{evidence_id} {state}", lambda: (lambda c: c if c["archive"]["state"] == state else None)(self.custody(evidence_id)), timeout, 0.5)

    def tail(self, types):
        """The event cursor at the current end of the journal (pages scan a
        bounded number of entries, so an empty page is not the end)."""
        cursor = ""
        while True:
            page = self.defender.events(cursor=cursor, limit=500, types=types, target=self.target)
            if page["next_cursor"] == cursor or (not page["events"] and not page["next_cursor"]):
                return cursor
            cursor = page["next_cursor"]

    def request_for(self, client, grant, label, deny, citations, duration=900):
        preview = client.preview({"type": "gateway.request_deny", "target": self.target, "deny": deny})
        return {"format": "drost.sentry.action-request.v2", "type": "gateway.request_deny", "target": self.target, "mode": "enforce",
                "duration_seconds": duration, "grant_id": grant["grant_id"], "grant_revision": grant["revision"],
                "preview_id": preview["preview_id"], "citations": {"evidence_ids": citations},
                "reason": "Deterministic qualification rule: " + label, "deny": deny,
                "idempotency_key": self.key(label), "agent_name": "e03-contract-client", "agent_version": "1.0.0"}

    def raw_audit(self, evidence_id):
        entries, after = [], 0
        while True:
            page = self.admin.request("GET", "/v1/admin/audit", query={"after": str(after), "limit": "500"})
            entries += [e for e in page["entries"] if e.get("operation") == "evidence.raw_read" and e.get("subject") == evidence_id]
            if not page["entries"] or page["next"] == after:
                return entries
            after = page["next"]

    # Phases.
    def phase_custody(self):
        caps = {c["id"]: c["status"] for c in self.defender.capabilities()["capabilities"]}
        need = ["evidence.archive_local", "evidence.custody_status", "actions.custody_conditions", "evidence.retention", "evidence.preservation"]
        self.check("capabilities.custody_reported", all(caps.get(c) == "implemented" for c in need) and caps.get("evidence.archive_s3") == "unqualified",
                   {c: caps.get(c) for c in need + ["evidence.archive_s3"]}, ["E03-A39"])
        gw1, gw2 = list(self.gateways)[:2]
        # Benign traffic and a baseline through both gateways.
        benign = []
        for i in range(24):
            m = self.marker("benign")
            status, _, _ = self.send((gw1, gw2)[i % 2], "GET", f"/api/items/{i % 10}", marker=m)
            benign.append((m, status))
        producers = set()
        for m, _ in benign[:4]:
            obs, raw = self.by_marker(m)
            producers.add(raw["record"]["identity"]["producer"])
            self.ids.setdefault("benign_evidence", []).append(obs["evidence_id"])
        self.check("producers.two_gateways", producers == set(self.gateways) and all(s == 200 for _, s in benign), sorted(producers), ["E03-A39"])

        # A suspicious body escalates; its evidence is local_durable and
        # still pending archive.
        cursor = self.tail(["escalation.raised"])
        m = self.marker("sqli")
        self.send(gw1, "POST", "/upload", marker=m, body=SQLI)
        obs, _ = self.by_marker(m)
        ev = obs["evidence_id"]
        self.ids["sqli_evidence"] = ev
        esc = self.wait("escalation", lambda: self.defender.events(cursor=cursor, limit=50, types=["escalation.raised"], target=self.target)["events"], 20, 0.1)
        data = esc[0]["data"]
        self.ids["incident"], self.ids["incident_revision"] = data["incident_id"], data["revision"]
        self.timings["observed_to_escalation_ms"] = int((parse_ts(esc[0]["recorded_at"]) - parse_ts(obs["observed_at"])) * 1000)
        c = self.custody(ev)
        self.check("custody.facts_while_pending", c["capture"]["status"] == "complete" and c["durability"]["state"] == "local_durable"
                   and c["availability"]["state"] == "available" and c["archive"]["state"] == "pending", c["archive"]["state"], ["E03-A21"])

        # The standing local_durable grant acts at once; the committed-only
        # grant is refused until the archive commits.
        deny = {"methods": ["POST"], "route": {"route_id": "upload"}, "headers": [{"name": "x-e03-block", "op": "present"}]}
        req = self.request_for(self.defender, self.grant_ref, "early control on pending evidence", deny, [ev])
        early = self.defender.create_action(req)
        state_then = self.custody(ev)["archive"]["state"]
        self.ids["early_action"] = early["action_id"]
        self.state["early_request"] = req
        self.check("grant.local_durable_acts_before_commit", early["state"] in ACTIVE and state_then == "pending", f"{early['state']} while archive {state_then}", ["E03-A24", "E03-A39"])
        deny_b = {"methods": ["POST"], "route": {"route_id": "upload"}, "headers": [{"name": "x-e03-other", "op": "present"}]}
        try:
            self.defender_b.create_action(self.request_for(self.defender_b, self.grant_b, "committed-only before commit", deny_b, [ev]))
            refused = None
        except APIError as e:
            refused = e.code
        self.check("grant.committed_only_refused_while_pending", refused == "evidence_durability_insufficient", refused, ["E03-A24"])
        committed = self.wait_custody(ev, "remote_committed")
        self.timings["observed_to_remote_committed_ms"] = int((parse_ts(committed["archive"]["committed_at"]) - parse_ts(obs["observed_at"])) * 1000)
        later = self.defender_b.create_action(self.request_for(self.defender_b, self.grant_b, "committed-only after commit", deny_b, [ev]))
        self.ids["committed_only_action"] = later["action_id"]
        self.check("grant.committed_only_after_commit", later["state"] in ACTIVE, later["state"], ["E03-A24", "E03-A39"])
        hist = [h["transition"] for h in committed["history"]]
        self.check("custody.history_truthful", hist[:2] == ["queued", "committed"], hist, ["E03-A21"])

        # The early control is verified through both gateways and blocks.
        got = self.wait_action(early["action_id"], ("verified", "verification_failed", "failed"), 45)
        ro = got.get("rollout") or {}
        self.check("action.verified_through_both_gateways", got["state"] == "verified" and ro.get("applied_executors") == 2,
                   f"{got['state']} applied={ro.get('applied_executors')}", ["E03-A39"])
        blocked = [self.send(gw, "POST", "/upload", marker=self.marker("blocked"), body=b"x=1", headers={"X-E03-Block": "1"})[0] for gw in (gw1, gw2)]
        self.check("action.effect_at_both_gateways", blocked == [403, 403], blocked, ["E03-A39"])

        # An upload kept open is evidence while open and final after it
        # closes, and its final record is archived.
        release = threading.Event()
        result = {}
        open_marker = self.marker("open-upload")

        def chunks():
            yield b"field=" + b"a" * 2048
            release.wait(30)
            yield b"&end=1"
        t = threading.Thread(target=lambda: result.update(zip(("status", "headers", "data"), self.send(gw2, "POST", "/upload", marker=open_marker, chunks=chunks()))))
        t.start()

        def open_obs():
            for o in self.recent(self.defender, 120):
                if o.get("stage") == "open" and o.get("http", {}).get("request_id"):
                    raw = self.defender.raw_access(o["evidence_id"], "qualification: open upload")
                    if raw["record"]["http"]["request"]["headers"].get("X-Fixture-Marker", [None])[0] == open_marker:
                        return o
            return None
        try:
            o = self.wait("open-stage observation", open_obs, 20, 0.2)
            rq = o["http"]["request_id"]
            view = self.defender.request("GET", f"/v1/transactions/{rq}", query={"target": self.target})
            self.check("live.open_while_in_flight", view["state"] == "open" and t.is_alive() and not result, view["state"], ["E03-A39"])
            self.ids["open_request_id"] = rq
        finally:
            release.set()
            t.join(35)
        final = self.wait("transaction final", lambda: (lambda v: v if v["state"] == "final" and v.get("final_evidence_id") else None)(
            self.defender.request("GET", f"/v1/transactions/{self.ids.get('open_request_id', 'x')}", query={"target": self.target})), 20)
        fc = self.wait_custody(final["final_evidence_id"], "remote_committed")
        self.check("live.final_record_archived", final["state"] == "final" and fc["archive"]["state"] == "remote_committed", final["final_evidence_id"], ["E03-A39"])

        # A short control the client then leaves alone: it must end at its
        # lease without any further call (checked in a later phase).
        short = self.defender.create_action(self.request_for(self.defender, self.grant_ref, "short control left to expire",
                                                             {"methods": ["POST"], "route": {"route_id": "upload"}, "headers": [{"name": "x-e03-short", "op": "present"}]}, [ev], duration=15))
        self.ids["short_action"] = short["action_id"]

        # Raw reads are audited with where the bytes came from.
        self.reader.raw_access(ev, "qualification: audited read")
        sources = {e.get("source") for e in self.raw_audit(ev) if e["outcome"] == "allowed"}
        self.check("audit.raw_reads_with_source", "local" in sources, sorted(s for s in sources if s), ["E03-A23"])
        self.save()

    def phase_outage(self):
        gw1 = list(self.gateways)[0]
        ids = []
        for i in range(3):
            m = self.marker("outage")
            self.send(gw1, "GET", f"/api/items/{i}", marker=m)
            obs, _ = self.by_marker(m)
            ids.append(obs["evidence_id"])
        self.ids["outage_evidence"] = ids
        # Longer than a segment's age plus its upload attempt: these records
        # would have committed by now if the archive were writable.
        time.sleep(45)
        states = [self.custody(e)["archive"]["state"] for e in ids]
        self.check("outage.pending_not_lost", all(s in ("pending", "overdue") for s in states), states, ["E03-A21"])
        raw = self.reader.raw_access(ids[0], "qualification: read during archive outage")
        self.check("outage.local_reads_continue", raw["verified"], ids[0], ["E03-A22"])
        self.save()

    def phase_recovered(self):
        for e in self.ids["outage_evidence"]:
            c = self.wait_custody(e, "remote_committed", 180)
            hist = [h["transition"] for h in c["history"]]
            self.check("outage.committed_after_recovery", "lost" not in hist and hist[-1] in ("committed", "recovered"), hist, ["E03-A21"])
        self.save()

    def phase_retention(self):
        inc, rev = self.ids["incident"], self.ids["incident_revision"]
        job = self.custodian.request("POST", "/v1/preservation/jobs", {"target": self.target, "incident_id": inc, "incident_revision": rev,
                                                                       "reason": "qualification incident", "idempotency_key": self.key("preserve incident")})
        done = self.wait("preservation", lambda: (lambda j: j if j["state"] in ("complete", "incomplete") else None)(
            self.custodian.request("GET", f"/v1/preservation/jobs/{job['job_id']}")), 120, 0.5)
        preserved = [r["evidence_id"] for r in done["records"] if r["state"] == "preserved"]
        self.ids["preservation_job"], self.ids["preserved_evidence"] = job["job_id"], preserved
        self.check("preservation.complete", done["state"] == "complete" and self.ids["sqli_evidence"] in preserved,
                   [r["state"] for r in done["records"]], ["E03-A29", "E03-A39"])
        scope = self.custodian.request("GET", "/v1/retention/scope", query={"target": self.target})
        policy = {"format": "drost.sentry.retention-policy.v1", "target": self.target, "enabled": True, "raw_seconds": 60, "derived_seconds": 86400, "scope": scope}
        plan = self.custodian.request("POST", "/v1/retention/plans", {"policy": policy})
        self.check("retention.plan_applicable", plan["state"] == "applicable", plan.get("problems"), ["E03-A26"])
        applied = self.custodian.request("PUT", f"/v1/retention/policies/{self.target}", {"plan_id": plan["plan_id"], "reason": "qualification"})
        self.check("retention.applied", applied["revision"] >= 1 and applied["enabled"], applied["revision"], ["E03-A26"])
        victim = next(e for e in self.ids["benign_evidence"] if e not in preserved)

        def expired():
            try:
                self.reader.raw_access(victim, "qualification: expired?")
                return None
            except APIError as e:
                return e.code
        code = self.wait("raw expiry", expired, 240, 2)
        self.check("retention.expired_answers_410", code == "evidence_expired", code, ["E03-A22", "E03-A26"])
        self.check("retention.custody_says_expired", self.custody(victim)["availability"]["state"] == "expired", victim, ["E03-A22"])
        sqli = self.ids["sqli_evidence"]

        def routine_expired():
            c = self.custody(sqli)
            return c if c["availability"].get("expired_at") else None
        c = self.wait("routine expiry of the preserved record", routine_expired, 240, 2)
        raw = self.reader.raw_access(sqli, "qualification: preserved read")
        sources = {e.get("source") for e in self.raw_audit(sqli) if e["outcome"] == "allowed"}
        self.check("preservation.read_after_routine_expiry", raw["verified"] and "preserved" in sources and "preserved" in c["availability"]["sources"],
                   sorted(s for s in sources if s), ["E03-A29", "E03-A39"])
        hold = self.custodian.request("POST", "/v1/holds", {"target": self.target, "evidence_ids": [victim], "reason": "too late", "idempotency_key": self.key("late hold")})
        self.check("hold.too_late_after_expiry", hold["records"][0]["outcome"] == "too_late", hold["records"][0], ["E03-A27"])
        short = self.defender.action(self.ids["short_action"])
        self.check("action.expired_without_client", short["state"] == "expired", short["state"], ["E03-A39"])
        self.save()

    def phase_restarted(self):
        sqli = self.ids["sqli_evidence"]
        self.check("restart.evidence_identity_stable", self.reader.observation(sqli)["evidence_id"] == sqli, sqli, ["E03-A40"])
        early = self.defender.action(self.ids["early_action"])
        self.check("restart.action_identity_stable", early["action_id"] == self.ids["early_action"] and early["state"] in ACTIVE, early["state"], ["E03-A40"])
        inc = self.defender.incident(self.ids["incident"])
        self.check("restart.incident_identity_stable", inc["incident_id"] == self.ids["incident"], inc.get("revision"), ["E03-A40"])
        replay = self.defender.create_action(self.state["early_request"])
        self.check("restart.idempotent_replay", replay["action_id"] == self.ids["early_action"], replay["action_id"], ["E03-A40"])
        raw = self.reader.raw_access(sqli, "qualification: after restart")
        self.check("restart.preserved_read", raw["verified"], sqli, ["E03-A39"])
        c = self.custody(self.ids["outage_evidence"][0])
        self.check("restart.custody_unchanged", c["archive"]["state"] == "remote_committed" or c["availability"]["state"] == "expired",
                   f"{c['archive']['state']}/{c['availability']['state']}", ["E03-A40"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True)
    ap.add_argument("--state-file", required=True)
    ap.add_argument("--phase", required=True, choices=["custody", "outage", "recovered", "retention", "restarted"])
    args = ap.parse_args()
    s = Scenario(args.profile, args.state_file)
    try:
        getattr(s, "phase_" + args.phase)()
    except Exception as exc:  # report what passed so far, then fail
        s.check(args.phase + ".completed", False, f"{type(exc).__name__}: {exc}")
    report = {"format": "drost.sentry.e03-scenario-phase.v1", "phase": args.phase, "passed": all(c["passed"] for c in s.checks),
              "checks": s.checks, "timings": s.timings, "identifiers": {k: v for k, v in s.ids.items() if not k.startswith("source_")}}
    print(json.dumps(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
