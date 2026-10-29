"""Failure matrix of an installed customer path (E04 CP-15), driven through
drostctl and Docker's own controls, observed at the application and through
the public API. Deterministic; no AI. Prints a JSON report.

    python3 tests/preview/failure_matrix.py --drostctl DROSTCTL --profile customer-profile.json \\
        --ca CA [--client-cert C --client-key K] --case app-restart|app-replace|certificate-rotation|spool-full

app-restart / app-replace: the application's container is restarted, or
recreated (a new container and address); Sentry needs no change and the
client path recovers. certificate-rotation (local test CA installations):
the issued certificate is removed as the operations guide documents, then
plan and prepare issue and serve a new one while clients keep working.
spool-full: the gateway's spool is limited to a few records and the
platform frozen (docker pause) so no record can be delivered; the drill
records what the capture-failure policy does (availability_preferred:
forwarded and counted as a capture gap; evidence_required: a Sentry 503
before the application), then unfreezes the platform, restores the limit
and checks the backlog is delivered and the gap reported.
"""

import argparse
import datetime
import json
import os
import shutil
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "clients", "python"))
from apphttp import Endpoint  # noqa: E402
from sentry_contract_client import SentryClient, read_token  # noqa: E402


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Matrix:
    def __init__(self, a):
        self.a = a
        self.profile = os.path.abspath(a.profile)
        self.dir = os.path.dirname(self.profile)
        self.p = json.load(open(self.profile))
        st = self.p["state_dir"]
        self.state = st if os.path.isabs(st) else os.path.join(self.dir, st)
        app = self.p["application"]
        port = int(self.p["front_door"]["listen"].rsplit(":", 1)[1])
        cert = (a.client_cert, a.client_key) if a.client_cert else None
        self.ep = Endpoint(app["hostname"], app["client_port"], "127.0.0.1", port, a.ca, cert)
        self.health = {"gitea": "/api/healthz", "ntfy": "/v1/health"}.get(self.p["adapter"].split("@")[0], "/")
        self.reader = SentryClient("http://" + self.p["platform"]["listen"], read_token(os.path.join(self.state, "secrets", "clients", "install-verifier.token")))
        self.checks, self.measured = {}, {}

    def check(self, name, ok, detail=""):
        self.checks[name] = {"passed": bool(ok), "detail": detail if isinstance(detail, str) else json.dumps(detail, default=str)[:600]}

    def ctl(self, *args):
        return subprocess.run([self.a.drostctl] + list(args), capture_output=True, text=True, timeout=900)

    def docker(self, *args):
        r = subprocess.run(["docker"] + list(args), capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            raise RuntimeError("docker %s: %s" % (" ".join(args[:3]), r.stderr.strip()))
        return r.stdout

    def container(self, component):
        out = self.docker("ps", "-a", "--filter", "label=ai.drost.sentry.installation=" + self.p["installation"], "--filter", "label=ai.drost.sentry.component=" + component, "--format", "{{.Names}}")
        return [n for n in out.split() if "canary" not in n][0]

    def monitor(self, path=None, headers=None):
        samples, stop = [], threading.Event()

        def run():
            while not stop.is_set():
                t = time.time()
                try:
                    st, h, _, _ = self.ep.request("GET", path or self.health, headers=headers, timeout=5)
                except Exception:  # noqa: BLE001
                    st, h = 0, {}
                samples.append((t, st, h.get("sentry-origin")))
                time.sleep(0.1)
        th = threading.Thread(target=run, daemon=True)
        th.start()

        def finish():
            stop.set()
            th.join(timeout=10)
            fails = [t for t, s, _ in samples if s == 0 or s >= 500]
            return {"requests": len(samples), "failed": len(fails), "outage_s": round(fails[-1] - fails[0], 2) if fails else 0.0, "samples": samples}
        return finish

    def plan_prepare(self, label):
        plan = os.path.join(self.dir, "plan-%s.json" % label)
        r = self.ctl("install", "plan", "-profile", self.profile, "-out", plan)
        if r.returncode != 0:
            return r
        return self.ctl("install", "prepare", "-profile", self.profile, "-plan", plan)

    def app_restart(self, recreate):
        app = self.p["application"]
        files = sum((["-f", f] for f in app["compose_files"]), [])
        finish = self.monitor()
        time.sleep(1)
        t = time.time()
        if recreate:
            self.docker("compose", "--project-directory", app["working_dir"], "-p", app["compose_project"], *files, "up", "-d", "--force-recreate", "--no-deps", app["service"])
        else:
            self.docker("compose", "--project-directory", app["working_dir"], "-p", app["compose_project"], *files, "restart", app["service"])
        deadline = time.time() + 120
        back = None
        while time.time() < deadline and back is None:
            try:
                if self.ep.request("GET", self.health, timeout=3)[0] == 200:
                    back = time.time()
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.2)
        time.sleep(2)
        m = finish()
        m.pop("samples")
        m["command_to_answer_s"] = round(back - t, 2) if back else None
        self.measured["application"] = m
        r = self.ctl("install", "verify", "-profile", self.profile, "-skip-action")
        self.check("client_path_recovers_without_sentry_change", back is not None, m)
        self.check("install_verify_after", r.returncode == 0, r.stdout[-300:] if r.returncode else "")

    def certificate_rotation(self):
        if self.p["tls"]["source"] != "local_ca":
            self.check("local_ca_installation", False, "this drill rotates a local test CA certificate; operator files are rotated by replacing them")
            return
        import hashlib
        import socket
        import ssl

        def served():
            ctx = ssl.create_default_context(cafile=self.a.ca)
            if self.a.client_cert:
                ctx.load_cert_chain(self.a.client_cert, self.a.client_key)
            port = int(self.p["front_door"]["listen"].rsplit(":", 1)[1])
            with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5), server_hostname=self.p["application"]["hostname"]) as s:
                return hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()
        before = served()
        tls = os.path.join(self.state, "secrets", "gateway", "tls")
        keep = os.path.join(self.dir, "rotated-out-%d" % int(time.time()))
        os.makedirs(keep)
        for f in ("server.crt", "server.key"):
            shutil.move(os.path.join(tls, f), os.path.join(keep, f))
        finish = self.monitor()
        r = self.plan_prepare("rotate")
        m = finish()
        m.pop("samples")
        after = served()
        self.measured["rotation"] = dict(m, before=before[:16], after=after[:16], prepare_tail=(r.stdout + r.stderr)[-400:])
        self.check("new_certificate_served", r.returncode == 0 and after != before, self.measured["rotation"])
        self.check("clients_kept_working", m["failed"] == 0, m)
        v = self.ctl("install", "verify", "-profile", self.profile, "-skip-action")
        self.check("install_verify_after", v.returncode == 0, v.stdout[-300:] if v.returncode else "")

    def spool_full(self):
        policy = self.p["gateway"]["capture_failure_policy"]
        original = json.load(open(self.profile))
        limited = json.loads(json.dumps(original))
        limited["revision"] += 1
        limits = json.loads(json.dumps(limited["gateway"].get("limits") or {}))
        limits["max_spool_bytes"] = 64 << 10
        limited["gateway"]["limits"] = limits
        json.dump(limited, open(self.profile, "w"), indent=2)
        try:
            r = self.plan_prepare("spool-limit")
            self.check("limit_applied", r.returncode == 0, (r.stdout + r.stderr)[-300:])
            platform = self.container("platform")
            since = time.time()
            self.docker("pause", platform)
            frozen_at = time.time()
            statuses = []
            try:
                for i in range(100):
                    try:
                        st, h, _, _ = self.ep.request("GET", "/?spool-drill=%d" % i, timeout=10)
                        statuses.append((st, h.get("sentry-origin")))
                    except Exception as e:  # noqa: BLE001
                        statuses.append((0, str(e)[:60]))
            finally:
                self.docker("unpause", platform)
            frozen = time.time() - frozen_at
            sentry503 = sum(1 for s, o in statuses if s == 503 and o == "sentry")
            served = sum(1 for s, _ in statuses if 0 < s < 500)
            self.measured["spool_full"] = {"policy": policy, "requests": len(statuses), "served": served, "sentry_503": sentry503, "other": len(statuses) - served - sentry503, "platform_frozen_s": round(frozen, 1)}
            if policy == "evidence_required":
                self.check("policy_enforced", sentry503 > 0 and served + sentry503 == len(statuses), self.measured["spool_full"])
            else:
                self.check("policy_enforced", served == len(statuses), self.measured["spool_full"])
            # The backlog drains and the gap is reported.
            gap = None
            deadline = time.time() + 300
            while time.time() < deadline and gap is None:
                page = self.reader.query_observations(self.p["target"]["id"], since=iso(since - 1), kinds=["capture_gap"], limit=50)
                if page["observations"]:
                    gap = page["observations"]
                else:
                    time.sleep(3)
            self.measured["capture_gaps"] = [{k: g.get(k) for k in ("observed_at", "completeness")} | {"gap": g.get("gap")} for g in (gap or [])][:5]
            self.check("capture_gap_reported", gap is not None, self.measured["capture_gaps"])
        finally:
            json.dump(original | {"revision": limited["revision"] + 1}, open(self.profile, "w"), indent=2)
            r = self.plan_prepare("spool-restore")
            self.check("limit_restored", r.returncode == 0, (r.stdout + r.stderr)[-300:])
            v = self.ctl("install", "verify", "-profile", self.profile, "-skip-action")
            self.check("install_verify_after", v.returncode == 0, v.stdout[-300:] if v.returncode else "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--drostctl", required=True)
    ap.add_argument("--profile", required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--client-cert")
    ap.add_argument("--client-key")
    ap.add_argument("--case", required=True, choices=["app-restart", "app-replace", "certificate-rotation", "spool-full"])
    a = ap.parse_args()
    m = Matrix(a)
    t = time.time()
    try:
        {"app-restart": lambda: m.app_restart(False), "app-replace": lambda: m.app_restart(True), "certificate-rotation": m.certificate_rotation, "spool-full": m.spool_full}[a.case]()
    except Exception as e:  # noqa: BLE001
        m.check("case_completed", False, "%s: %s" % (type(e).__name__, e))
    rep = {"case": a.case, "installation": m.p["installation"], "started_at": iso(t), "seconds": round(time.time() - t, 1),
           "passed": all(c["passed"] for c in m.checks.values()), "checks": m.checks, "measured": m.measured}
    print(json.dumps(rep, indent=1, default=str))
    sys.exit(0 if rep["passed"] else 1)


if __name__ == "__main__":
    main()
