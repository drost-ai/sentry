"""Emergency restoration drills (E04 CP-11) against an installed customer
application. Faults are injected with Docker's own controls; everything
else goes through the public drostctl commands, the platform API and the
application's observable behavior. Deterministic, no AI. Prints a JSON
report and exits non-zero when a check fails.

    python3 tests/preview/restoration_drill.py --drostctl DROSTCTL --profile customer-profile.json \\
        --operator-key operator.key --ca ca.pem --app gitea --app-user U --app-password P \\
        --scenario gateway-crash-loop|platform-outage [--client-cert C --client-key K]

gateway-crash-loop: the gateway's configuration is made unloadable and the
gateway restarted, so Docker's restart policy restarts it into the same
failure. The drill measures detection by drostctl install status, checks
that nothing restores traffic by itself, restores it with the operator
command, checks TLS, client authentication and the application's own
authentication on the restored path, repairs the gateway, ends the
restoration with the deliberate return-to-Sentry check (an established
restoration connection is closed, a request is captured again) and checks
the platform's reconciled record and that no evidence was made of the
restored traffic.

platform-outage: the platform is stopped. The drill records what the
gateway does without it, then opens the restoration path with the platform
down, restarts the front door while it is open, stops the front door across
the activation's expiry, replays the expired activation (refused), starts
the platform again and checks reconciliation and custody.
"""

import argparse
import datetime
import hashlib
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "clients", "python"))

import apps  # noqa: E402
from apphttp import Endpoint  # noqa: E402
from sentry_contract_client import SentryClient, read_token  # noqa: E402


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_time(s):
    s = s.rstrip("Z")
    if "." in s:
        head, frac = s.split(".", 1)
        s = head + "." + frac[:6]
    else:
        s += ".0"
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=datetime.timezone.utc).timestamp()


def first_json(text):
    i = text.find("{")
    if i < 0:
        return None
    try:
        return json.JSONDecoder().raw_decode(text[i:])[0]
    except ValueError:
        return None


class Drill:
    def __init__(self, a):
        self.a = a
        self.profile = os.path.abspath(a.profile)
        self.dir = os.path.dirname(self.profile)
        self.p = json.load(open(self.profile))
        self.inst, self.target = self.p["installation"], self.p["target"]["id"]
        self.state = os.path.join(self.dir, self.p["state_dir"])
        app, fd = self.p["application"], self.p["front_door"]
        self.client_cert = (a.client_cert, a.client_key) if a.client_cert else None
        self.connect_port = int(fd["listen"].rsplit(":", 1)[1])
        self.ep = Endpoint(app["hostname"], app["client_port"], "127.0.0.1", self.connect_port, a.ca, self.client_cert)
        self.health = {"gitea": "/api/healthz", "ntfy": "/v1/health"}.get(a.app, "/")
        self.t0 = time.time()
        self.checks, self.timeline, self.measured, self.notes = {}, {}, {}, []
        self.samples, self.stop = [], threading.Event()
        platform = "http://" + self.p["platform"]["listen"]
        self.admin = SentryClient(platform, read_token(os.path.join(self.state, "secrets", "clients", "admin.token")))
        self.reader = SentryClient(platform, read_token(os.path.join(self.state, "secrets", "clients", "install-verifier.token")))

    # Recording.
    def mark(self, name, t=None):
        self.timeline[name] = round((t or time.time()) - self.t0, 3)
        return t or time.time()

    def check(self, name, ok, detail=""):
        self.checks[name] = {"passed": bool(ok), "detail": detail if isinstance(detail, str) else json.dumps(detail, default=str)[:600]}
        return ok

    # Tools.
    def ctl(self, *args, timeout=240):
        t = time.time()
        r = subprocess.run([self.a.drostctl] + list(args), capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr, time.time() - t

    def docker(self, *args, check=True):
        r = subprocess.run(["docker"] + list(args), capture_output=True, text=True, timeout=120)
        if check and r.returncode != 0:
            raise RuntimeError("docker %s: %s" % (" ".join(args), r.stderr.strip()))
        return r.stdout.strip()

    def container(self, component):
        out = self.docker("ps", "-a", "--filter", "label=ai.drost.sentry.installation=" + self.inst, "--filter", "label=ai.drost.sentry.component=" + component, "--format", "{{.Names}}")
        names = [n for n in out.splitlines() if n and "canary" not in n]
        if len(names) != 1:
            raise RuntimeError("expected one %s container, found %r" % (component, names))
        return names[0]

    def inspect(self, name):
        return json.loads(self.docker("inspect", name))[0]

    def status(self):
        rc, out, err, _ = self.ctl("install", "status", "-profile", self.profile, "-json", timeout=120)
        return first_json(out) or {"problems": ["status failed: " + err.strip()]}

    def fd_status(self):
        rc, out, err, _ = self.ctl("emergency", "status", "-profile", self.profile)
        return first_json(out) or {}

    def audit(self):
        rc, out, err, _ = self.ctl("emergency", "audit", "-profile", self.profile)
        doc = first_json(out)
        if rc != 0 or doc is None:
            raise RuntimeError("audit: " + err.strip())
        return doc

    # Client traffic: one new connection per request, every 100 ms.
    def monitor(self):
        def run():
            while not self.stop.is_set():
                t = time.time()
                try:
                    code = self.ep.request("GET", self.health, timeout=3)[0]
                except Exception:  # noqa: BLE001
                    code = 0
                self.samples.append((t, code))
                time.sleep(0.1)
        th = threading.Thread(target=run, daemon=True)
        th.start()
        return th

    def ok(self, code):
        return 0 < code < 500

    def first(self, after, success):
        for t, code in list(self.samples):
            if t >= after and self.ok(code) == success:
                return t
        return None

    def count(self, start, end, success):
        return sum(1 for t, c in list(self.samples) if start <= t < end and self.ok(c) == success)

    # TLS facts on the client path.
    def peer_cert_sha(self, with_cert=True):
        ctx = ssl.create_default_context(cafile=self.a.ca)
        if with_cert and self.client_cert:
            ctx.load_cert_chain(*self.client_cert)
        raw = socket.create_connection(("127.0.0.1", self.connect_port), timeout=10)
        s = ctx.wrap_socket(raw, server_hostname=self.p["application"]["hostname"])
        try:
            if not with_cert:
                # TLS 1.3 reports a missing client certificate after the
                # handshake: a request must fail.
                s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (self.health, self.ep.authority)).encode())
                if not s.recv(1):
                    raise ssl.SSLError("closed")
            return hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()
        finally:
            s.close()

    def reviewed_cert_sha(self):
        tls = self.p["tls"]
        path = tls.get("cert_file") or os.path.join(self.state, "secrets", "gateway", "tls", "server.crt")
        pem = open(path).read()
        start = pem.index("-----BEGIN CERTIFICATE-----")
        end = pem.index("-----END CERTIFICATE-----", start) + len("-----END CERTIFICATE-----")
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem[start:end])).hexdigest()

    def auth_preserved(self, prefix):
        reviewed = self.reviewed_cert_sha()
        try:
            got = self.peer_cert_sha()
        except Exception as e:  # noqa: BLE001
            got = "error: %s" % e
        self.check(prefix + "presents_reviewed_certificate", got == reviewed, "%s vs reviewed %s" % (got[:16], reviewed[:16]))
        if self.p["tls"].get("client_auth") == "require":
            try:
                self.peer_cert_sha(with_cert=False)
                refused = False
            except (ssl.SSLError, OSError):
                refused = True
            self.check(prefix + "client_certificate_required", refused, "a client without a certificate is refused")
        res = getattr(apps, self.a.app)(self.ep, self.a.app_user, self.a.app_password)
        failed = [k for k, v in res.items() if not v["passed"]]
        self.check(prefix + "application_controls", not failed, failed or sorted(res))

    def held_connection(self):
        c = self.ep.connection(timeout=10)
        c.request("GET", self.health, headers={"Host": self.ep.authority})
        c.getresponse().read()
        return c

    def held_closed(self, c):
        try:
            c.request("GET", self.health, headers={"Host": self.ep.authority})
            c.getresponse().read()
            return False
        except Exception:  # noqa: BLE001
            return True
        finally:
            c.close()

    def operator_restorations(self):
        return self.admin.request("GET", "/v1/admin/targets/%s/operator-restorations" % self.target)["restorations"]

    def observations_between(self, start, end):
        page = self.reader.query_observations(self.target, since=iso(start), until=iso(end), limit=200)
        return page["observations"]

    def wait_for(self, what, fn, within):
        deadline = time.time() + within
        while time.time() < deadline:
            v = fn()
            if v:
                return v
            time.sleep(0.5)
        self.notes.append("timed out waiting for " + what)
        return None

    def activate(self, reason, duration, pending=None):
        args = ["emergency", "activate", "-profile", self.profile, "-key", self.a.operator_key, "-reason", reason, "-duration", str(duration)]
        if pending:
            args += ["-pending", pending]
        rc, out, err, secs = self.ctl(*args, timeout=120)
        return rc, first_json(out), err.strip(), secs

    def end(self):
        rc, out, err, secs = self.ctl("emergency", "end", "-profile", self.profile, "-key", self.a.operator_key, timeout=180)
        return rc, first_json(out), err.strip(), secs

    def report(self):
        passed = all(c["passed"] for c in self.checks.values())
        return {"scenario": self.a.scenario, "installation": self.inst, "application": self.a.app, "started_at": iso(self.t0), "passed": passed,
                "checks": self.checks, "timeline_seconds": self.timeline, "measured": self.measured, "notes": self.notes,
                "client_samples": {"total": len(self.samples), "failed": sum(1 for _, c in self.samples if not self.ok(c))}}


def client_view(d, t_fault, t_cmd):
    """What the monitoring client saw: its first failed request after the
    fault and its first answered request after the operator's command."""
    t_fail, t_back = d.first(t_fault, False), d.first(t_cmd, True)
    if t_fail:
        d.mark("first_client_failure", t_fail)
    if t_back:
        d.mark("first_client_success_after_command", t_back)
        d.measured["client_outage_seconds"] = round(t_back - (t_fail or t_fault), 2)
        d.measured["fault_to_operator_command_seconds"] = round(t_cmd - t_fault, 2)


def active_token(d):
    """The open activation as the front door persisted it (its state
    directory is on the host), kept to replay it later."""
    try:
        return json.load(open(os.path.join(d.state, "edge", "frontdoor-state", "state.json"))).get("active", "")
    except (OSError, ValueError) as e:
        d.notes.append("front door state not readable from the host: %s" % e)
        return ""


def replay(d, token, act):
    """Send an old activation again through drostctl's pending-token path
    (the way an interrupted command re-sends it)."""
    pending = os.path.join(d.dir, "replayed-activation.pending")
    with open(pending, "w") as f:
        json.dump({"kind": "activation", "token": token, "restoration_id": act["restoration_id"], "generation": act["generation"], "expires_at": act["expires_at"]}, f)
    os.chmod(pending, 0o600)
    try:
        rc, res, err, _ = d.activate("replay of an ended restoration", 60, pending=pending)
    finally:
        if os.path.exists(pending):
            os.remove(pending)
    return rc, res, err


def restoration_window(d, rid):
    for r in d.operator_restorations():
        if r["restoration_id"] == rid:
            return r
    return None


def gateway_crash_loop(d):
    gw = d.container("gateway")
    cfg = os.path.join(d.state, "config", "gateway.json")
    original = open(cfg, "rb").read()
    d.monitor()
    time.sleep(2)
    d.check("baseline_traffic", d.count(d.t0, time.time(), True) > 0)
    head0 = d.fd_status().get("audit_head_seq", 0)
    restored = False
    try:
        # Fault: a configuration the gateway cannot load, then a restart;
        # Docker's restart policy restarts it into the same failure.
        t_fault = d.mark("fault_injected")
        with open(cfg, "r+b") as f:
            f.seek(0)
            f.truncate()
            f.write(b'{"format": "drost.sentry.gateway-config.v1", "drill": "crash loop"}\n')
            f.flush()
            os.fsync(f.fileno())
        d.docker("restart", "-t", "5", gw)
        loops = d.wait_for("the gateway crash loop", lambda: d.inspect(gw)["RestartCount"] >= 2 or None, 60)
        d.check("crash_loop", loops, "restart count %d" % d.inspect(gw)["RestartCount"])
        d.mark("crash_loop_observed")

        def detected():
            st = d.status()
            hits = [p for p in st.get("problems", []) if "gateway" in p or "does not answer" in p]
            return hits or None
        hits = d.wait_for("detection", detected, 120)
        t_detect = d.mark("detected_by_status")
        d.check("detected_by_install_status", hits, hits)
        d.measured["fault_to_detection_seconds"] = round(t_detect - t_fault, 2)

        # Nothing restores traffic by itself.
        time.sleep(5)
        fds = d.fd_status()
        entries = [e for e in d.audit()["entries"] if e["seq"] > head0]
        kinds = sorted({e["kind"] for e in entries})
        late = d.count(t_fault + 6, time.time(), True)
        d.check("no_automatic_bypass", fds.get("mode") == "sentry" and not fds.get("active") and "activation_accepted" not in kinds and "restored_connection" not in kinds and late == 0,
                "mode %s, audit kinds %s, %d successes during the fault" % (fds.get("mode"), kinds, late))

        # The operator's command.
        t_cmd = d.mark("operator_command")
        rc, act, err, secs = d.activate("drill: gateway crash loop", 900)
        d.mark("operator_command_returned")
        d.check("operator_activation", rc == 0 and act and act.get("verify_status"), act or err)
        d.measured["command_to_verified_traffic_seconds"] = (act or {}).get("command_to_verified_traffic_seconds")
        d.measured["command_wall_seconds"] = round(secs, 3)
        d.check("within_60_seconds_of_command", act and 0 < act.get("command_to_verified_traffic_seconds", 999) <= 60, act)
        rid = (act or {}).get("restoration_id", "")
        time.sleep(1)
        client_view(d, t_fault, t_cmd)

        token = active_token(d)
        d.auth_preserved("restored_")
        held = d.held_connection()

        # Repair: the reviewed configuration back, byte for byte.
        with open(cfg, "r+b") as f:
            f.seek(0)
            f.truncate()
            f.write(original)
            f.flush()
            os.fsync(f.fileno())
        restored = True
        d.mark("gateway_configuration_repaired")
        d.docker("restart", "-t", "5", gw)

        def stable():
            i = d.inspect(gw)
            if not i["State"]["Running"]:
                return None
            n = i["RestartCount"]
            time.sleep(3)
            i = d.inspect(gw)
            return i["State"]["Running"] and i["RestartCount"] == n
        d.check("gateway_recovered", d.wait_for("gateway recovery", stable, 120))
        d.mark("gateway_running")

        # Return to Sentry, deliberately.
        t_end = d.mark("operator_end")
        rc, res, err, secs = d.end()
        d.mark("operator_end_returned")
        ret = (res or {}).get("return_to_sentry") or {}
        retire = (res or {}).get("retirement") or {}
        d.measured["end_command_seconds"] = round(secs, 3)
        d.measured["return_request_to_evidence_seconds"] = ret.get("request_to_evidence_seconds")
        d.check("retirement_receipt_verified", retire.get("receipt_verified") and retire.get("cause") == "retired" and retire.get("restoration_id") == rid, retire or err)
        d.check("established_restoration_connection_closed", d.held_closed(held) and retire.get("connections_closed", 0) >= 1, "connections closed %s" % retire.get("connections_closed"))
        d.check("return_to_sentry", rc == 0 and ret.get("evidence_id") and not ret.get("problems"), ret or err)
        time.sleep(2)
        d.check("traffic_through_sentry_after_return", d.count(t_end + 1, time.time(), True) > 0 and d.fd_status().get("mode") == "sentry")
        if token:
            # The retired activation has not expired; replaying it cannot
            # reopen the path.
            rc, _, err = replay(d, token, act)
            d.check("retired_activation_refused", rc != 0 and "retired" in err and d.fd_status().get("mode") == "sentry", err[-300:])

        rec = restoration_window(d, rid)
        d.check("platform_record_restored", rec and rec["coverage"] == "restored" and rec["closure"]["cause"] == "retired" and not rec["traffic"]["captured_by_sentry"]
                and rec["traffic"]["recorded_connections"] > 0, rec)
        if rec:
            d.measured["restored_connections_recorded"] = rec["traffic"]["recorded_connections"] + rec["traffic"]["unrecorded_connections"]
            obs = d.observations_between(parse_time(rec["activated_at"]) + 0.5, parse_time(rec["closure"]["closed_at"]) - 0.5)
            d.check("no_evidence_from_restored_traffic", len(obs) == 0, "%d observations inside the restoration" % len(obs))
    finally:
        if not restored:
            with open(cfg, "r+b") as f:
                f.seek(0)
                f.truncate()
                f.write(original)
            d.docker("restart", gw, check=False)
        d.stop.set()


def platform_outage(d):
    plat, fdc = d.container("platform"), d.container("frontdoor")
    d.monitor()
    time.sleep(2)
    d.check("baseline_traffic", d.count(d.t0, time.time(), True) > 0)
    try:
        t_fault = d.mark("platform_stopped")
        d.docker("stop", "-t", "10", plat)

        def detected():
            hits = [p for p in d.status().get("problems", []) if p.startswith("platform unreachable")]
            return hits or None
        hits = d.wait_for("detection", detected, 120)
        t_detect = d.mark("detected_by_status")
        d.check("detected_by_install_status", hits, hits)
        d.measured["fault_to_detection_seconds"] = round(t_detect - t_fault, 2)
        time.sleep(3)
        served = d.count(t_fault + 1, time.time(), True)
        failed = d.count(t_fault + 1, time.time(), False)
        d.measured["gateway_with_platform_down"] = "%d served, %d failed (capture policy %s: the gateway keeps custody in its local spool)" % (served, failed, d.p["gateway"]["capture_failure_policy"])
        fds = d.fd_status()
        d.check("no_automatic_bypass", fds.get("mode") == "sentry" and not fds.get("active"), "mode %s" % fds.get("mode"))

        # Restoration needs no platform.
        t_cmd = d.mark("operator_command")
        rc, act, err, secs = d.activate("drill: control plane outage", 60)
        d.mark("operator_command_returned")
        d.check("operator_activation_without_platform", rc == 0 and act and act.get("verify_status"), act or err)
        d.measured["command_to_verified_traffic_seconds"] = (act or {}).get("command_to_verified_traffic_seconds")
        d.measured["command_wall_seconds"] = round(secs, 3)
        d.check("within_60_seconds_of_command", act and 0 < act.get("command_to_verified_traffic_seconds", 999) <= 60, act)
        rid, gen, expires = act["restoration_id"], act["generation"], parse_time(act["expires_at"])
        token = active_token(d)
        d.auth_preserved("restored_")

        # The front door restarts while the restoration is open: it resumes.
        d.mark("frontdoor_restart")
        d.docker("restart", "-t", "5", fdc)
        resumed = d.wait_for("front door after restart", lambda: (lambda s: s if s.get("mode") == "restoration" else None)(d.fd_status()), 60)
        d.check("restoration_resumes_after_frontdoor_restart", resumed and resumed["active"]["restoration_id"] == rid, (resumed or {}).get("active"))
        t_res = d.mark("frontdoor_resumed")
        time.sleep(1)
        d.check("traffic_after_frontdoor_restart", d.count(t_res, time.time() + 0.01, True) > 0)

        # The front door is down across the expiry: it closes the
        # restoration at start, and the expired activation cannot reopen it.
        held = d.held_connection()
        stop_at = max(time.time(), expires - 15)
        time.sleep(max(0, stop_at - time.time()))
        d.mark("frontdoor_stopped")
        d.docker("stop", "-t", "5", fdc)
        d.check("established_connection_closed_by_stop", d.held_closed(held))
        time.sleep(max(0, expires + 5 - time.time()))
        d.mark("frontdoor_started_after_expiry")
        d.docker("start", fdc)
        after = d.wait_for("front door after expiry", lambda: (lambda s: s if s.get("mode") else None)(d.fd_status()), 60)
        d.check("expired_while_stopped_closes", after and after.get("mode") == "sentry" and after.get("retired_through", 0) >= gen, after)
        closures = [e for e in d.audit()["entries"] if e["kind"] == "closure" and e.get("restoration_id") == rid]
        detail = closures[-1]["detail"] if closures else {}
        d.check("closure_recorded_expired", detail.get("cause") == "expired" and detail.get("expired_while_stopped") is True, detail)
        if token:
            rc, _, err = replay(d, token, act)
            d.check("expired_activation_refused", rc != 0 and d.fd_status().get("mode") == "sentry", err[-300:])

        # The platform returns: custody of what the gateway spooled, and
        # reconciliation of the restoration.
        t_ret = d.mark("platform_started")
        d.docker("start", plat)
        back = d.wait_for("platform", lambda: (lambda st: st if not any(p.startswith("platform unreachable") for p in st.get("problems", [])) and st.get("platform_components") else None)(d.status()), 120)
        d.check("platform_back", back)
        rc, out, err, _ = d.ctl("emergency", "reconcile", "-profile", d.profile)
        rec_doc = first_json(out) or {}
        d.check("reconciled", rc == 0 and rec_doc.get("imported_entries", 0) > 0, err[-300:] or rec_doc.get("reconciliation", {}).get("head_seq"))
        rec = restoration_window(d, rid)
        d.check("platform_record_restored", rec and rec["coverage"] == "restored" and rec["closure"]["cause"] == "expired" and rec["closure"].get("expired_while_stopped")
                and not rec["traffic"]["captured_by_sentry"], rec)
        if rec:
            obs = d.observations_between(parse_time(rec["activated_at"]) + 0.5, parse_time(rec["closure"]["closed_at"]) - 0.5)
            # The front door was stopped and then in Sentry mode near the
            # end of the window; only restored connections count here.
            restored_window_end = min(parse_time(rec["closure"]["closed_at"]), expires) - 0.5
            inside = [o for o in obs if parse_time(o["observed_at"]) < restored_window_end]
            d.check("no_evidence_from_restored_traffic", len(inside) == 0, "%d observations inside the restoration" % len(inside))
        spooled = d.wait_for("spooled evidence", lambda: d.observations_between(t_fault + 1, t_cmd - 1), 90) or []
        d.check("outage_traffic_in_custody", len(spooled) > 0, "%d observations captured while the platform was down, delivered after it returned" % len(spooled))
        time.sleep(2)
        d.check("traffic_through_sentry_after_return", d.count(t_ret, time.time(), True) > 0)
    finally:
        d.docker("start", plat, check=False)
        d.docker("start", fdc, check=False)
        d.stop.set()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--drostctl", required=True)
    ap.add_argument("--profile", required=True)
    ap.add_argument("--operator-key", required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--app", required=True, choices=["gitea", "ntfy"])
    ap.add_argument("--app-user", required=True)
    ap.add_argument("--app-password", required=True)
    ap.add_argument("--client-cert")
    ap.add_argument("--client-key")
    ap.add_argument("--scenario", required=True, choices=["gateway-crash-loop", "platform-outage"])
    a = ap.parse_args()
    d = Drill(a)
    try:
        {"gateway-crash-loop": gateway_crash_loop, "platform-outage": platform_outage}[a.scenario](d)
    except Exception as e:  # noqa: BLE001
        d.check("drill_completed", False, "%s: %s" % (type(e).__name__, e))
    rep = d.report()
    print(json.dumps(rep, indent=1, sort_keys=True, default=str))
    sys.exit(0 if rep["passed"] else 1)


if __name__ == "__main__":
    main()
