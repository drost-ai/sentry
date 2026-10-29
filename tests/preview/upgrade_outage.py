"""Client interruption during release changes that recreate the front door
(E04 CP-15, lead decision on CPR-05): repeated upgrade and rollback of an
installed customer path while clients keep connecting. Deterministic; no
AI. Prints a JSON report; exits 1 if any change leaves clients without an
answer for longer than the budget.

    python3 tests/preview/upgrade_outage.py --drostctl DROSTCTL --profile customer-profile.json \\
        --ca CA [--client-cert C --client-key K] --to RELEASE_B --back RELEASE_A [--runs 3] [--budget 30]

The profile must run RELEASE_A. Each run upgrades to RELEASE_B and rolls
back to RELEASE_A with drostctl install plan and prepare, the way an
operator does. During each change:
  - new connections: a TLS connection, one request and close, every 50 ms,
    through the front door's client listener; the unavailable interval is
    the longest span from the last answer before a failure to the first
    answer after it;
  - established connections: four keep-alive connections, each sending a
    request every 250 ms; a broken one is counted, reconnected and the
    time to its next answer recorded.
The plan must disclose the change as planned maintenance (front door
recreated, outage budget). After each change a verify without a new
action (-skip-action: a partial check, not a fresh proof of enforcement)
confirms the path.
"""

import argparse
import datetime
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time


def now():
    return time.monotonic()


class Clients:
    """New-connection probes and established keep-alive connections."""

    def __init__(self, host, port, sni, authority, path, ctx):
        self.host, self.port, self.sni, self.authority, self.path, self.ctx = host, port, sni, authority, path, ctx
        self.stop = threading.Event()
        self.probes = []  # (start, ok)
        self.held = []  # per connection: list of events
        self.threads = []

    def connect(self, timeout=3):
        c = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)
        sock = socket.create_connection((self.host, self.port), timeout)
        c.sock = self.ctx.wrap_socket(sock, server_hostname=self.sni)
        return c

    def request(self, c):
        c.request("GET", self.path, headers={"Host": self.authority, "Connection": "keep-alive"})
        r = c.getresponse()
        r.read()
        return r.status

    def prober(self):
        while not self.stop.is_set():
            t = now()
            ok = False
            try:
                c = self.connect()
                ok = self.request(c) < 500
                c.close()
            except Exception:  # noqa: BLE001
                pass
            self.probes.append((t, ok))
            time.sleep(0.05)

    def holder(self, events):
        c, opened, pending = None, None, None
        while not self.stop.is_set():
            try:
                if c is None:
                    c, opened = self.connect(), now()
                    events.append({"opened": opened})
                self.request(c)
                if pending is not None:
                    pending["reconnected_after"] = round(now() - pending["broken"], 2)
                    pending = None
            except Exception as e:  # noqa: BLE001
                if c is not None:
                    try:
                        c.close()
                    except Exception:  # noqa: BLE001
                        pass
                    c = None
                    if pending is None:
                        pending = {"broken": now(), "lived": round(now() - opened, 1), "error": type(e).__name__, "reconnected_after": None}
                        events.append(pending)
                time.sleep(0.1)
                continue
            time.sleep(0.25)

    def start(self):
        th = threading.Thread(target=self.prober, daemon=True)
        th.start()
        self.threads.append(th)
        for _ in range(4):
            ev = []
            self.held.append(ev)
            th = threading.Thread(target=self.holder, args=(ev,), daemon=True)
            th.start()
            self.threads.append(th)

    def finish(self):
        self.stop.set()
        for th in self.threads:
            th.join(timeout=10)
        # Longest span without an answer to a new connection.
        worst, last_ok, failing, failures = 0.0, None, False, 0
        for t, ok in self.probes:
            if ok:
                if failing and last_ok is not None:
                    worst = max(worst, t - last_ok)
                last_ok, failing = t, False
            else:
                failing, failures = True, failures + 1
        if failing and last_ok is not None:
            worst = max(worst, self.probes[-1][0] - last_ok)
        breaks = [e for ev in self.held for e in ev if "broken" in e]
        return {"new_connection_attempts": len(self.probes), "new_connection_failures": failures,
                "unavailable_s": round(worst, 2),
                "established_connections": len(self.held), "established_broken": len(breaks),
                "reconnect_s": sorted(e["reconnected_after"] for e in breaks if e["reconnected_after"] is not None),
                "not_reconnected": sum(1 for e in breaks if e["reconnected_after"] is None)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--drostctl", required=True)
    ap.add_argument("--profile", required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--client-cert")
    ap.add_argument("--client-key")
    ap.add_argument("--to", required=True, help="release directory to upgrade to")
    ap.add_argument("--back", required=True, help="release directory the installation runs (rolled back to)")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--budget", type=float, default=30.0)
    a = ap.parse_args()
    profile = os.path.abspath(a.profile)
    pdir = os.path.dirname(profile)
    p = json.load(open(profile))
    app = p["application"]
    host, port = p["front_door"]["listen"].rsplit(":", 1)
    host = "127.0.0.1" if host in ("0.0.0.0", "") else host
    authority = app["hostname"] + ("" if app["client_port"] == 443 else ":%d" % app["client_port"])
    health = {"gitea": "/api/healthz", "ntfy": "/v1/health"}.get(p["adapter"].split("@")[0], "/")
    ctx = ssl.create_default_context(cafile=a.ca)
    if a.client_cert:
        ctx.load_cert_chain(a.client_cert, a.client_key)

    def ctl(*args):
        return subprocess.run([a.drostctl] + list(args), capture_output=True, text=True, timeout=900)

    changes, passed = [], True
    for run in range(1, a.runs + 1):
        for label, rel in (("upgrade", a.to), ("rollback", a.back)):
            p = json.load(open(profile))
            p["revision"] += 1
            p["release"]["dir"] = os.path.abspath(rel)
            json.dump(p, open(profile, "w"), indent=2)
            plan_file = os.path.join(pdir, "plan-outage-%d-%s.json" % (run, label))
            plan = ctl("install", "plan", "-profile", profile, "-out", plan_file)
            disclosed = "PLANNED MAINTENANCE" in plan.stdout and "front door recreated" in plan.stdout
            clients = Clients(host, int(port), app["hostname"], authority, health, ctx)
            clients.start()
            time.sleep(2)
            t0 = time.time()
            prep = ctl("install", "prepare", "-profile", profile, "-plan", plan_file)
            prepare_s = round(time.time() - t0, 1)
            time.sleep(5)
            m = clients.finish()
            v = ctl("install", "verify", "-profile", profile, "-skip-action")
            ok = plan.returncode == 0 and prep.returncode == 0 and v.returncode == 0 and disclosed and m["unavailable_s"] <= a.budget and m["not_reconnected"] == 0
            passed = passed and ok
            changes.append(dict(m, run=run, change=label, release=os.path.basename(rel.rstrip("/")), prepare_s=prepare_s,
                                plan_discloses_maintenance=disclosed, prepare_exit=prep.returncode, verify_exit=v.returncode,
                                within_budget=m["unavailable_s"] <= a.budget, passed=ok,
                                prepare_tail=(prep.stdout + prep.stderr)[-300:] if prep.returncode else ""))
    worst = max((c["unavailable_s"] for c in changes), default=None)
    rep = {"format": "drost.sentry.upgrade-outage-run.v1", "installation": p["installation"], "at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
           "budget_s": a.budget, "runs": a.runs, "changes": changes, "worst_unavailable_s": worst,
           "established_broken_total": sum(c["established_broken"] for c in changes), "passed": passed}
    print(json.dumps(rep, indent=1))
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
