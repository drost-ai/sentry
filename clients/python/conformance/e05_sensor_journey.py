"""E05 sensor investigation journey (deterministic contract client).

Starts from a real sensor event's incident and walks the public HTTP API
only, as an external investigator would, with fixed rules written by the
test author (this is a conformance harness, not an agent):

  coverage    per source and plane, as the platform states it; every
              required plane is reported by some source
  incident    the newest incident of the workload (source key pod:<uid>)
              and each signal's cited evidence, read as sensor projections
  relations   from a cited exec: the process's other records by exec ID
              (exit, file, socket); the pod's records by pod UID and
              container ID; socket records joined by cookie; audit records
              by audit ID. Each relationship is reported as observed (a
              shared identifier the source stated) or inferred (a join the
              agent made, e.g. a state change joined to its owner)
  paging      a small page size walks the same records as one large page
  raw         an audited raw read returns the source bytes; a principal
              without evidence.raw_read is refused
  assess      an assessment citing the sensor evidence is accepted; an
              invalid citation and a cross-target query are refused

The JSON report holds identifiers, counts and check results only: no
source bytes, argv, log content or audit originals.
"""

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from sentry_contract_client import APIError, SentryClient, read_token  # noqa: E402


class Journey:
    def __init__(self, args):
        self.args = args
        self.inv = SentryClient(args.platform, read_token(args.investigator_token))
        self.reader = SentryClient(args.platform, read_token(args.reader_token)) if args.reader_token else None
        if args.ca:
            import ssl
            import urllib.request
            ctx = ssl.create_default_context(cafile=args.ca)
            for c in (self.inv, self.reader):
                if c:
                    c._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
        self.checks = []
        self.report = {"target": args.target, "pod_uid": args.pod, "checks": self.checks}

    def check(self, name, ok, **detail):
        self.checks.append({"check": name, "pass": bool(ok), **detail})
        print(("PASS " if ok else "FAIL ") + name + (" " + json.dumps(detail, sort_keys=True) if detail else ""))

    def refused(self, fn, code):
        try:
            fn()
        except APIError as e:
            return e.code == code or (code is None and e.status in (403, 404)), e.code
        return False, "accepted"

    def coverage(self):
        cov = self.inv.sensor_coverage(self.args.target)
        states = {}
        for src in cov["sources"]:
            for p in src["planes"]:
                states.setdefault(p["plane"], []).append(p["state"])
        self.report["coverage"] = states
        # A plane is covered when some source reports it running, including
        # degraded (it lost events and says so); stale sources (stopped or
        # retired) and unavailable or unconfigured planes do not count.
        for plane in self.args.planes.split(","):
            covered = [s for s in states.get(plane, []) if s in ("verified", "available", "degraded")]
            self.check("coverage:" + plane, covered, states=states.get(plane, []))

    def incident(self):
        incs = [i for i in self.inv.incidents(self.args.target, limit=100) if i.get("source_key") == "pod:" + self.args.pod]
        self.check("incident:found", incs, count=len(incs))
        if not incs:
            return None
        inc = self.inv.incident(max(incs, key=lambda i: i.get("revision", 0))["incident_id"])
        cited = {}
        for s in inc["signals"]:
            for ev in s["evidence"]:
                obs = self.inv.sensor_observation(ev)
                cited[ev] = obs
        self.report["incident"] = {"incident_id": inc["incident_id"], "revision": inc["revision"], "rule_set": inc["rule_set_version"],
                                   "signals": [{"rule_id": s["rule_id"], "class": s["class"], "count": s["count"]} for s in inc["signals"]],
                                   "uncertainties": inc["uncertainties"], "unavailable_planes": inc.get("unavailable_planes")}
        self.check("incident:cites_sensor_evidence", cited and all(o["workload"]["pod_uid"] == self.args.pod for o in cited.values()),
                   incident=inc["incident_id"], cited=len(cited))
        return inc, cited

    def relations(self, cited):
        execs = [o for o in cited.values() if o["kind"] == "process_exec"]
        self.check("relations:cited_exec", execs, count=len(execs))
        if not execs:
            return None
        ex = execs[0]
        exec_id, container = ex["process"]["exec_id"], ex["workload"].get("container_id")
        by_exec = list(self.inv.iter_sensor(self.args.target, exec_id=exec_id))
        kinds = sorted({o["kind"] for o in by_exec})
        # The exec ID finds the lifetime's own records and its children's
        # execs (their parent exec ID).
        children = [o for o in by_exec if o["kind"] == "process_exec" and o["process"].get("parent_exec_id") == exec_id and o["process"]["exec_id"] != exec_id]
        self.check("relations:exec_id_observed", "process_exec" in kinds and all(
            (o.get("process") or {}).get("exec_id") == exec_id or (o.get("file") or {}).get("exec_id") == exec_id or
            ((o.get("socket") or {}).get("process") or {}).get("exec_id") == exec_id or o in children for o in by_exec), kinds=kinds, children=len(children))
        since = self.args.since
        pod_records = list(self.inv.iter_sensor(self.args.target, pod_uid=self.args.pod, since=since))
        planes = {}
        for o in pod_records:
            planes[o.get("plane") or o["kind"]] = planes.get(o.get("plane") or o["kind"], 0) + 1
        self.report["pod_records_by_plane"] = planes
        self.check("relations:pod_uid_observed", all(o["workload"]["pod_uid"] == self.args.pod or (o.get("inventory") or {}).get("uid") == self.args.pod for o in pod_records), planes=planes)
        if container:
            by_container = list(self.inv.iter_sensor(self.args.target, container_id=container, since=since))
            self.check("relations:container_id_observed", by_container and all(o["workload"].get("container_id") == container for o in by_container), count=len(by_container))
        sockets = [o for o in pod_records if o["kind"] == "socket_event"]
        joined = [o for o in sockets if o["socket"].get("owner_joined_by_cookie")]
        cookies = {o["socket"].get("cookie") for o in sockets if o["socket"]["semantics"] in ("connect_attempt", "accept")}
        self.report["relationships"] = {
            "observed": ["exec_id (collector)", "pod_uid and container_id (inventory join of the collector's container ID)", "socket cookie (kernel)", "audit_id (API server)"],
            "inferred": ["state_change owner (joined by socket cookie: %d records)" % len(joined), "Service VIP -> backend pod (not observed: socket addresses are pre-NAT)"],
        }
        self.check("relations:state_changes_join_known_sockets", all(o["socket"].get("cookie") in cookies for o in joined) and all(
            "socket_owner_joined_by_cookie" in o.get("uncertainties", []) for o in joined), joined=len(joined), sockets=len(sockets))
        audits = [o for o in self.inv.iter_sensor(self.args.target, kinds=["k8s_audit"], since=since) if o["audit"]["object"].get("name") == self.args.pod_name]
        if audits:
            aid = audits[0]["audit"]["audit_id"]
            stages = list(self.inv.iter_sensor(self.args.target, audit_id=aid))
            self.check("relations:audit_id_observed", stages and all(o["audit"]["audit_id"] == aid for o in stages), stages=sorted(o["audit"]["stage"] for o in stages))
        return ex

    def paging(self):
        big = [o["evidence_id"] for o in self.inv.iter_sensor(self.args.target, limit=500, pod_uid=self.args.pod, since=self.args.since)]
        small = [o["evidence_id"] for o in self.inv.iter_sensor(self.args.target, limit=7, pod_uid=self.args.pod, since=self.args.since)]
        self.check("paging:same_records", big == small and len(big) > 7, records=len(big))

    def raw(self, ex):
        r = self.inv.sensor_raw_access(ex["evidence_id"], "E05 journey: verify the cited exec")
        rec = r["record"]
        projected = self.inv.sensor_observation(ex["evidence_id"])["process"]
        self.check("raw:audited_source_bytes", r.get("verified") and r.get("access_audit_id") and rec["process_exec"].get("argv") is not None and
                   "argv" not in projected, access_audit_id=r.get("access_audit_id"), projected_argv_bytes=projected.get("argv_bytes"))
        if self.reader:
            ok, code = self.refused(lambda: self.reader.sensor_raw_access(ex["evidence_id"], "no grant"), "raw_read_not_granted")
            self.check("raw:refused_without_grant", ok, code=code)

    def assess(self, inc, ex):
        key = "e05-journey-" + inc["incident_id"][3:15] + "-" + str(inc["revision"])
        a = self.inv.submit_assessment({"target": self.args.target, "incident_id": inc["incident_id"], "incident_revision": inc["revision"],
                                        "citations": [ex["evidence_id"]], "verdict": "benign", "confidence": "high",
                                        "summary": "E05 qualification ground truth run by the operator (deterministic journey client).",
                                        "agent_name": "e05-journey-client", "agent_version": "1", "idempotency_key": key})
        self.check("assess:accepted_with_sensor_citation", a.get("assessment_id"), assessment_id=a.get("assessment_id"))
        bogus = "ev1_" + "0" * 32
        ok, code = self.refused(lambda: self.inv.submit_assessment({"target": self.args.target, "incident_id": inc["incident_id"], "incident_revision": inc["revision"],
                                                                    "citations": [bogus], "verdict": "benign", "confidence": "low", "summary": "invalid citation",
                                                                    "agent_name": "e05-journey-client", "agent_version": "1", "idempotency_key": key + "-bad"}), "citation_invalid")
        self.check("assess:invalid_citation_refused", ok, code=code)
        ok, code = self.refused(lambda: self.inv.query_sensor("other-target", limit=1), None)
        self.check("assess:cross_target_refused", ok, code=code)

    def run(self):
        start = time.time()
        self.coverage()
        found = self.incident()
        if found:
            inc, cited = found
            ex = self.relations(cited)
            self.paging()
            if ex:
                self.raw(ex)
                self.assess(inc, ex)
        self.report["seconds"] = round(time.time() - start, 3)
        self.report["result"] = "pass" if self.checks and all(c["pass"] for c in self.checks) else "fail"
        if self.args.report:
            with open(self.args.report, "w", encoding="utf-8") as f:
                json.dump(self.report, f, indent=2, sort_keys=True)
        print("RESULT", self.report["result"])
        return 0 if self.report["result"] == "pass" else 1


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--platform", required=True)
    p.add_argument("--ca", help="platform CA file (TLS)")
    p.add_argument("--investigator-token", required=True, help="owner-only token file of a defender with evidence.raw_read and assessment.submit")
    p.add_argument("--reader-token", help="owner-only token file of a principal without evidence.raw_read")
    p.add_argument("--target", required=True)
    p.add_argument("--pod", required=True, help="pod UID of the workload under investigation")
    p.add_argument("--pod-name", required=True, help="pod name (audit objects name it)")
    p.add_argument("--since", required=True, help="RFC 3339 start of the ground-truth window")
    p.add_argument("--planes", default="process,file,flow,log,audit,inventory")
    p.add_argument("--report")
    return Journey(p.parse_args()).run()


if __name__ == "__main__":
    sys.exit(main())
