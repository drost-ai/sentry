"""Public install conformance driver (E04 CP-14).

Runs the packaged customer journey on a fresh copy of an example
application, using only public surfaces: drostctl commands, the public HTTP
API through the reference client, the MCP stdio bridge through a generic
MCP client, and the application's own behavior. Docker is used only to run
the stand-in customer application and, for the emergency drill, to inject
the gateway failure. Deterministic; no AI. It never reads Sentry's
databases or state files to decide success.

It writes a drost.sentry.install-ledger.v1 ledger (preview contract,
"Evidence ledger") and a JSON report into the work directory. A driver run
is a builder rehearsal unless an independent operator runs it: independent
acceptance is CP-17's.

    python3 tests/preview/conformance.py --drostctl DROSTCTL --mcp SENTRY_MCP \\
        --release DIR --trust-policy FILE [--upgrade-release DIR] --app gitea|ntfy \\
        --work DIR --operator NAME [ports and options, see --help]

On failure or interruption it stops only what the run created (the
installation's projects, after restoring the application's exposure, and
the run's application copy) and keeps the work directory, the state
directory and every volume.
"""

import argparse
import datetime
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "clients", "python"))

import apps  # noqa: E402
from apphttp import Endpoint  # noqa: E402
from mcpclient import StdioClient  # noqa: E402
from sentry_contract_client import APIError, SentryClient, read_token  # noqa: E402

PASSWORD = "synthetic-e04-password"
APPS = {
    "gitea": {"service": "gitea", "port": 3000, "user": "qual-admin", "health": "/api/healthz", "client_auth": "none", "catalog": "bbolt", "capture": "availability_preferred"},
    "ntfy": {"service": "ntfy", "port": 8080, "user": "qual-user", "health": "/v1/health", "client_auth": "require", "catalog": "postgresql", "capture": "evidence_required"},
}


def now():
    return time.time()


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def first_json(text):
    i = text.find("{")
    if i < 0:
        return None
    try:
        return json.JSONDecoder().raw_decode(text[i:])[0]
    except ValueError:
        return None


class Failed(Exception):
    pass


class Run:
    def __init__(self, a):
        self.a = a
        self.cfg = APPS[a.app]
        self.run_id = a.run_id or secrets.token_hex(3)
        self.name = "conf-%s-%s" % (a.app, self.run_id)
        self.work = os.path.abspath(a.work)
        self.hostname = "%s.example.test" % self.name
        self.started = now()
        self.phases, self.checks, self.failures, self.harness = [], {}, [], []
        self.attempts = 0
        self.state = {"prepared": False, "cut_over": False, "app_up": False, "removed": False}
        self.ready_at = self.verified_at = None
        self.verified_action = None
        self.log = open(os.path.join(self.work, "commands.log"), "a")

    # Recording.
    def check(self, name, ok, detail=""):
        self.checks[name] = {"passed": bool(ok), "detail": detail if isinstance(detail, str) else json.dumps(detail, default=str)[:800]}
        if not ok:
            self.failures.append({"check": name, "detail": self.checks[name]["detail"], "at": iso(now())})
        return ok

    def require(self, name, ok, detail=""):
        if not self.check(name, ok, detail):
            raise Failed(name)

    def phase(self, name, kind="automated", note=""):
        run = self

        class P:
            def __enter__(self):
                self.t = now()
                return self

            def __exit__(self, et, ev, tb):
                run.phases.append({"phase": name, "kind": kind, "started_at": iso(self.t), "finished_at": iso(now()),
                                   "seconds": round(now() - self.t, 3), "outcome": "ok" if et is None else "failed", "note": note})
                return False
        return P()

    # Tools.
    def ctl(self, *args, timeout=900, ok=True):
        self.attempts += 1
        t = now()
        r = subprocess.run([self.a.drostctl] + list(args), capture_output=True, text=True, timeout=timeout)
        self.log.write("[%s] drostctl %s -> %d (%.1fs)\n%s\n%s\n" % (iso(t), " ".join(args), r.returncode, now() - t, r.stdout[-4000:], r.stderr[-4000:]))
        self.log.flush()
        if ok and r.returncode != 0:
            raise Failed("drostctl %s: %s" % (" ".join(args[:2]), (r.stderr or r.stdout).strip()[-600:]))
        return r

    def docker(self, *args, check=True, timeout=300):
        self.harness.append("docker " + " ".join(args))
        r = subprocess.run(["docker"] + list(args), capture_output=True, text=True, timeout=timeout)
        self.log.write("[%s] docker %s -> %d\n%s\n" % (iso(now()), " ".join(args), r.returncode, (r.stdout + r.stderr)[-2000:]))
        if check and r.returncode != 0:
            raise Failed("docker %s: %s" % (" ".join(args[:3]), r.stderr.strip()[-400:]))
        return r

    def wait(self, what, fn, within, every=0.5):
        deadline = now() + within
        while now() < deadline:
            v = fn()
            if v:
                return v
            time.sleep(every)
        raise Failed("timed out waiting for " + what)

    @property
    def profile(self):
        return os.path.join(self.work, "customer-profile.json")

    def endpoint(self, cert=True):
        c = None
        if cert and self.cfg["client_auth"] != "none":
            d = os.path.join(self.state_dir, "secrets", "clients")
            c = (os.path.join(d, "edge-client.crt"), os.path.join(d, "edge-client.key"))
        return Endpoint(self.hostname, self.a.client_port, "127.0.0.1", self.a.client_port, self.ca_file, c)

    @property
    def state_dir(self):
        p = json.load(open(self.profile))
        return os.path.join(self.work, p["state_dir"]) if not os.path.isabs(p["state_dir"]) else p["state_dir"]

    @property
    def ca_file(self):
        return os.path.join(self.state_dir, "secrets", "clients", "edge-ca.pem")

    def client(self, name):
        p = json.load(open(self.profile))
        return SentryClient("http://" + p["platform"]["listen"], read_token(os.path.join(self.state_dir, "secrets", "clients", name + ".token")))

    def container(self, component):
        r = self.docker("ps", "-a", "--filter", "label=ai.drost.sentry.installation=" + self.name, "--filter", "label=ai.drost.sentry.component=" + component, "--format", "{{.Names}}")
        names = [n for n in r.stdout.split() if "canary" not in n]
        if len(names) != 1:
            raise Failed("expected one %s container, found %r" % (component, names))
        return names[0]

    def origin_status(self):
        import urllib.request
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d%s" % (self.a.app_port, self.cfg["health"]), timeout=5) as r:
                return r.status
        except Exception as e:  # noqa: BLE001
            return str(e)[:120]

    def phase_of_install(self):
        r = self.ctl("install", "status", "-profile", self.profile, "-json", ok=False)
        return ((first_json(r.stdout) or {}).get("installation") or {}).get("phase")

    # The operator's rollback of a cutover and a fresh cutover after it. On
    # the same port (--client-port equal to --app-port) the front door holds
    # the application's former binding, so the revert must release it
    # before the application takes it back.
    def revert_drill(self):
        a = self.a
        with self.phase("revert_cutover"):
            r = self.ctl("install", "revert-cutover", "-profile", self.profile, ok=False)
            origin, phase = self.origin_status(), self.phase_of_install()
            self.check("revert_restores_application", r.returncode == 0 and origin == 200 and phase == "reverted",
                       {"exit": r.returncode, "origin": origin, "phase": phase, "same_port": a.client_port == a.app_port, "tail": (r.stdout + r.stderr)[-400:]})
            again = self.ctl("install", "revert-cutover", "-profile", self.profile, ok=False)
            self.check("repeated_revert_is_refused_truthfully", again.returncode != 0 and "no cutover to revert" in again.stderr and self.origin_status() == 200,
                       (again.stdout + again.stderr)[-200:])
        with self.phase("cutover_again"):
            change = os.path.join(self.work, "change-again.json")
            self.ctl("install", "app-change", "-profile", self.profile, "-out", change)
            self.ctl("install", "cutover", "-profile", self.profile, "-plan", os.path.join(self.work, "plan.json"), "-app-change", change)
            r = self.ctl("install", "verify", "-profile", self.profile, "-skip-action", ok=False)
            v = first_json(r.stdout) or {}
            self.check("cutover_again_verified", r.returncode == 0 and v.get("checks") and all(v["checks"].values()),
                       {"checks": v.get("checks"), "former_bindings": (v.get("details") or {}).get("former_origin_bindings")})

    # The stand-in customer application (a prerequisite, not installation).
    def start_application(self):
        src = open(os.path.join(REPO, "examples", "customer-apps", self.a.app, "compose.yaml")).read()
        src = re.sub(r"(?m)^name: .*$", "name: " + self.name + "-app", src)
        src = src.replace('"127.0.0.1:%d:%d"' % (self.cfg["port"], self.cfg["port"]), '"127.0.0.1:%d:%d"' % (self.a.app_port, self.cfg["port"]))
        base = "https://%s:%d" % (self.hostname, self.a.client_port)
        src = src.replace("gitea.example.test:8443/", "%s:%d/" % (self.hostname, self.a.client_port)).replace("DOMAIN: gitea.example.test", "DOMAIN: " + self.hostname)
        src = src.replace("NTFY_BASE_URL: https://ntfy.example.test:8443", "NTFY_BASE_URL: " + base)
        appdir = os.path.join(self.work, "app")
        os.makedirs(appdir, exist_ok=True)
        with open(os.path.join(appdir, "compose.yaml"), "w") as f:
            f.write(src)
        self.app_project = self.name + "-app"
        self.docker("compose", "-f", os.path.join(appdir, "compose.yaml"), "up", "-d", timeout=600)
        self.state["app_up"] = True
        import urllib.request

        def healthy():
            try:
                with urllib.request.urlopen("http://127.0.0.1:%d%s" % (self.a.app_port, self.cfg["health"]), timeout=3) as r:
                    return r.status == 200
            except Exception:  # noqa: BLE001
                return False
        self.wait("the application", healthy, 180)
        if self.a.app == "gitea":
            self.docker("compose", "-f", os.path.join(appdir, "compose.yaml"), "exec", "-T", "gitea", "gitea", "admin", "user", "create", "--admin", "--username", self.cfg["user"],
                        "--password", PASSWORD, "--email", "qual-admin@example.test", "--must-change-password=false")

    # The journey.
    def journey(self):
        a = self.a
        with self.phase("environment", "wait_prerequisite", "stand-in customer application started by the harness; operator restoration key created"):
            self.start_application()
            os.makedirs(os.path.join(self.work, "operator"), exist_ok=True)
            self.ctl("emergency", "keygen", "-key", os.path.join(self.work, "operator", "operator.key"), "-public", os.path.join(self.work, "operator", "operator.pub"))
        self.ready_at = now()
        with self.phase("obtain_artifacts", "wait_download", "the release directory was already on the host"):
            self.require("release_present", os.path.exists(os.path.join(a.release, "release-manifest.json")))
        arch = subprocess.run(["docker", "version", "--format", "{{.Server.Arch}}"], capture_output=True, text=True).stdout.strip()
        with self.phase("verify_artifacts"):
            rep = first_json(self.ctl("release", "verify", "-dir", a.release, "-policy", a.trust_policy, "-arch", arch).stdout)
            self.artifacts = {"release": rep.get("version"), "manifest_sha256": rep.get("manifest_sha256"), "class": rep.get("class"), "provenance": rep.get("provenance"), "attestation": rep.get("attestation")}
            self.check("release_verified", rep.get("manifest_sha256"), rep.get("class_note", ""))
        with self.phase("discover"):
            self.discovery = first_json(self.ctl("discover", "-project", self.app_project, "-json").stdout)
            elig = self.discovery["eligibility"]
            self.require("platform_not_ineligible", elig["status"] != "ineligible", elig)
        with self.phase("draft_profile"):
            r = self.ctl("profile", "draft", "-project", self.app_project, "-installation", self.name, "-owner", a.operator, "-hostname", self.hostname,
                         "-release", a.release, "-trust-policy", a.trust_policy, "-operator-key", os.path.join(self.work, "operator", "operator.pub"),
                         "-tls-source", "local_ca", "-client-auth", self.cfg["client_auth"], "-capture-policy", self.cfg["capture"], "-catalog", self.cfg["catalog"],
                         "-listen", "%s:%d" % (a.listen_host, a.client_port), "-staging-listen", "127.0.0.1:%d" % a.staging_port, "-control-listen", "127.0.0.1:%d" % a.control_port,
                         "-platform-listen", "127.0.0.1:%d" % a.platform_port, "-subnet", a.subnet, "-out", self.profile)
            self.check("profile_drafted", os.path.exists(self.profile), r.stdout[-300:])
            self.ctl("profile", "validate", "-profile", self.profile)
        with self.phase("review_plan", note="builder rehearsal: the driver reviewed the plan"):
            self.ctl("install", "plan", "-profile", self.profile, "-out", os.path.join(self.work, "plan.json"))
        with self.phase("approve_plan", "wait_approval", "builder rehearsal: approved by the driver at once"):
            pass
        with self.phase("prepare"):
            self.state["prepared"] = True
            self.ctl("install", "prepare", "-profile", self.profile, "-plan", os.path.join(self.work, "plan.json"))
        with self.phase("review_app_change", note="builder rehearsal: the application settings were set in the stand-in application's file"):
            self.ctl("install", "app-change", "-profile", self.profile, "-out", os.path.join(self.work, "change.json"))
        with self.phase("approve_app_change", "wait_approval", "builder rehearsal"):
            pass
        with self.phase("cutover"):
            self.state["cut_over"] = True
            self.ctl("install", "cutover", "-profile", self.profile, "-plan", os.path.join(self.work, "plan.json"), "-app-change", os.path.join(self.work, "change.json"))
        with self.phase("verify_install"):
            r = self.ctl("install", "verify", "-profile", self.profile, ok=False)
            v = first_json(r.stdout) or {}
            self.require("install_verified", r.returncode == 0 and v.get("checks") and all(v["checks"].values()), v.get("checks"))
        with self.phase("onboard_agent"):
            agent_dir = os.path.join(self.work, "agent")
            self.ctl("agent", "create", "-profile", self.profile, "-name", "conf-agent", "-dir", agent_dir, "-max-duration", "900")
            r = self.ctl("agent", "test", "-profile", self.profile, "-name", "conf-agent", "-bridge", a.mcp, ok=False)
            self.check("agent_http_and_mcp", r.returncode == 0, (r.stdout + r.stderr)[-300:])
        self.conn = json.load(open(os.path.join(agent_dir, "agent.json")))
        self.ep = self.endpoint()
        self.mcp = StdioClient([a.mcp, "serve", "-config", self.conn["mcp_bridge_config"]])
        self.mcp.initialize()
        with self.phase("scoped_action"):
            act, self.marker = self.agent_deny(300)
        with self.phase("verify_action"):
            state = self.wait("verification", lambda: (lambda s: s if s in ("verified", "verification_failed", "failed", "denied") else None)(self.mcp.call("sentry_get_action", {"action_id": act["action_id"]})[0]["state"]), 120, 0.3)
            # The marked request goes to "/": health routes are protected
            # (no control may affect them).
            st, h, _, _ = self.ep.request("GET", "/", headers={self.marker: "1"})
            st2 = self.ep.request("GET", "/")[0]
            t = now()
            self.verified_action = {"action_id": act["action_id"], "state": state, "marked_request": st, "sentry_origin": h.get("sentry-origin"), "unmarked_request": st2, "observed_at": iso(t)}
            self.require("action_verified_with_effect", state == "verified" and st == 403 and h.get("sentry-origin") == "sentry" and st2 < 500, self.verified_action)
            # The budget clock stops only at a verified action with its
            # effect observed at the application.
            self.verified_at = t
        self.after_budget()

    def agent_deny(self, duration):
        """A harmless deny of a unique header, created over MCP under the
        agent's standing grant, citing evidence of real traffic."""
        for i in range(6):
            self.ep.request("GET", "/" if i % 2 else self.cfg["health"])
        time.sleep(1)
        obs = self.wait("evidence", lambda: self.mcp.call("sentry_query_observations", {"query": {"since": iso(now() - 60), "limit": 20}})[0].get("observations"), 30)
        marker = "x-conformance-" + secrets.token_hex(3)
        pred = {"headers": [{"name": marker, "op": "present"}]}
        pv, err = self.mcp.call("sentry_preview_action", {"preview": {"type": "gateway.request_deny", "target": self.conn["target"], "deny": pred}})
        self.require("preview", not err and pv.get("preview_id"), pv)
        req = {"format": "drost.sentry.action-request.v1", "type": "gateway.request_deny", "target": self.conn["target"], "mode": "enforce", "duration_seconds": duration,
               "grant_id": self.conn["grant_id"], "grant_revision": self.conn["grant_revision"], "preview_id": pv["preview_id"], "citations": {"evidence_ids": [obs[-1]["evidence_id"]]},
               "reason": "conformance: harmless deny of a unique header", "idempotency_key": "conf-" + marker, "deny": pred, "agent_name": "conformance-driver", "agent_version": "1"}
        act, err = self.mcp.call("sentry_create_action", {"action": req})
        self.require("action_created", not err and act.get("action_id"), act)
        return act, marker

    def after_budget(self):
        a = self.a
        # A short control, then the agent leaves: the control expires
        # without any agent or client present.
        with self.phase("agent_absence_expiry", note="after the budget clock"):
            act, marker = self.agent_deny(20)
            self.wait("verification", lambda: self.mcp.call("sentry_get_action", {"action_id": act["action_id"]})[0]["state"] == "verified", 120, 0.3)
            self.mcp.close()
            denied = self.ep.request("GET", "/", headers={marker: "1"})[0]
            reader = self.client("install-verifier")
            end = self.wait("expiry", lambda: (lambda x: x if x["state"] in ("expired", "reverted") else None)(reader.action(act["action_id"])), 120, 1)
            after = self.ep.request("GET", "/", headers={marker: "1"})[0]
            self.check("control_expires_without_agent", denied == 403 and end["state"] == "expired" and after < 400, "denied %d, state %s, after expiry %d" % (denied, end["state"], after))
        # Capture, detection and escalation with no agent connected.
        with self.phase("escalation_without_agent"):
            reader = self.client("install-verifier")
            cursor = ""
            while True:  # to the journal head
                page = reader.events(cursor=cursor, limit=500)
                cursor = page["next_cursor"]
                if not page["events"]:
                    break
            self.ep.request("GET", "/?q=conformance-%s;cat%%20/etc/passwd" % self.run_id)
            esc = None
            deadline = now() + 60
            while now() < deadline and esc is None:
                page = reader.events(cursor=cursor, limit=100, wait=5, types=["escalation.raised"], target=self.conn["target"])
                for e in page["events"]:
                    esc = e
                cursor = page["next_cursor"]
            data = (esc or {}).get("data") or {}
            self.check("escalation_raised", esc is not None, data)
            if esc:
                self.measured_escalation_ms = data.get("observed_to_escalation_ms")
        with self.phase("application_behaviors"):
            res = getattr(apps, a.app)(self.ep, self.cfg["user"], PASSWORD)
            failed = [k for k, v in res.items() if not v["passed"]]
            self.check("application_behaviors_through_sentry", not failed, failed or sorted(res))
        if a.revert_drill:
            self.revert_drill()
        if a.upgrade_release:
            for label, rel in (("upgrade", a.upgrade_release), ("rollback", a.release)):
                with self.phase(label):
                    p = json.load(open(self.profile))
                    p["revision"] += 1
                    p["release"]["dir"] = os.path.abspath(rel)
                    json.dump(p, open(self.profile, "w"), indent=2)
                    plan = self.ctl("install", "plan", "-profile", self.profile, "-out", os.path.join(self.work, "plan-%s.json" % label)).stdout
                    self.check(label + "_planned", ("release change: " + label) in plan, [l for l in plan.splitlines() if l.startswith("release change")])
                    self.ctl("install", "prepare", "-profile", self.profile, "-plan", os.path.join(self.work, "plan-%s.json" % label))
                    r = self.ctl("install", "verify", "-profile", self.profile, ok=False)
                    v = first_json(r.stdout) or {}
                    self.check(label + "_verified", r.returncode == 0 and all((v.get("checks") or {"x": False}).values()), v.get("checks"))
        else:
            self.check("upgrade_and_rollback", False, "not run: no --upgrade-release given")
        with self.phase("support_export"):
            out = os.path.join(self.work, "support.tar.gz")
            r = self.ctl("install", "support-bundle", "-profile", self.profile, "-out", out, ok=False)
            self.check("support_bundle", r.returncode == 0 and os.path.getsize(out) > 0, (r.stderr or r.stdout)[-200:])
        with self.phase("emergency_restoration"):
            gw = self.container("gateway")
            self.docker("stop", "-t", "5", gw)
            r = self.ctl("emergency", "activate", "-profile", self.profile, "-key", os.path.join(self.work, "operator", "operator.key"), "-reason", "conformance: gateway stopped", "-duration", "300", ok=False)
            act = first_json(r.stdout) or {}
            st = self.ep.request("GET", self.cfg["health"])[0]
            self.check("restored_traffic", r.returncode == 0 and act.get("verify_status") and st < 500, {"activate": act, "health": st})
            self.docker("start", gw)
            time.sleep(3)
            r = self.ctl("emergency", "end", "-profile", self.profile, "-key", os.path.join(self.work, "operator", "operator.key"), ok=False)
            res = first_json(r.stdout) or {}
            ret = res.get("return_to_sentry") or {}
            self.check("returned_to_sentry", r.returncode == 0 and ret.get("evidence_id") and not ret.get("problems"), ret or r.stderr[-300:])
            self.restoration_seconds = act.get("command_to_verified_traffic_seconds")
        with self.phase("uninstall_preserves_data"):
            self.owned_resources = self.owned()
            self.ctl("install", "remove", "-profile", self.profile, "-restore-application")
            self.state.update(removed=True, cut_over=False, prepared=False)
            import urllib.request
            try:
                with urllib.request.urlopen("http://127.0.0.1:%d%s" % (a.app_port, self.cfg["health"]), timeout=5) as resp:
                    origin = resp.status
            except Exception as e:  # noqa: BLE001
                origin = str(e)
            kept = [d for d in ("secrets", "platform-state", "gateway-state", "edge") if os.path.isdir(os.path.join(self.state_dir, d))]
            vols = self.docker("volume", "ls", "--format", "{{.Name}}").stdout.split()
            app_vols = [v for v in vols if v.startswith(self.app_project.replace(".", ""))]
            owned_vols = [v for v in vols if v.startswith("drost-sentry-" + self.name)]
            self.preserved = kept + app_vols + owned_vols
            self.check("uninstall_restores_application_and_keeps_data", origin == 200 and len(kept) == 4 and app_vols and (self.cfg["catalog"] != "postgresql" or owned_vols),
                       {"origin": origin, "state": kept, "app_volumes": app_vols, "sentry_volumes": owned_vols})

    # Ownership and cleanup.
    def owned(self):
        r = subprocess.run(["docker", "ps", "-a", "--filter", "label=ai.drost.sentry.installation=" + self.name, "--format", "{{.Names}}"], capture_output=True, text=True)
        n = subprocess.run(["docker", "network", "ls", "--filter", "label=ai.drost.sentry.installation=" + self.name, "--format", "{{.Name}}"], capture_output=True, text=True)
        return sorted(r.stdout.split()) + sorted("network " + x for x in n.stdout.split())

    def cleanup(self):
        """Stop only what this run created; keep state, volumes and the
        work directory."""
        try:
            if self.state["cut_over"]:
                self.ctl("install", "remove", "-profile", self.profile, "-restore-application", ok=False)
            elif self.state["prepared"]:
                self.ctl("install", "remove", "-profile", self.profile, ok=False)
        finally:
            if self.state["app_up"] and not self.a.keep:
                self.docker("compose", "-p", self.app_project, "-f", os.path.join(self.work, "app", "compose.yaml"), "stop", check=False)

    def ledger(self, completed):
        end = now()
        sums = {k: round(sum(p["seconds"] for p in self.phases if p["kind"] == k), 3) for k in ("active_human", "wait_prerequisite", "wait_download", "wait_approval")}
        r2v = round(self.verified_at - self.ready_at, 3) if self.verified_at and self.ready_at else None
        disc = getattr(self, "discovery", None) or {}
        host = disc.get("host", {})
        return {
            "format": "drost.sentry.install-ledger.v1", "run_id": self.name, "run_class": self.a.run_class, "operator": self.a.operator, "application": self.a.app,
            "platform": disc.get("eligibility", {}).get("platform"), "host_class": host.get("host_class"),
            "environment": {k: host.get(k) for k in ("docker_version", "compose_version", "operating_system", "kernel", "arch", "cpus", "memory_mib")},
            "contract_version": disc.get("eligibility", {}).get("contract_version"), "artifacts": getattr(self, "artifacts", {}),
            "environment_ready_at": iso(self.ready_at) if self.ready_at else None, "verified_action_at": iso(self.verified_at) if self.verified_at else None, "finished_at": iso(end),
            "phases": self.phases, "ready_to_verified_seconds": r2v, "total_elapsed_seconds": round(end - self.started, 3),
            "active_human_seconds": sums["active_human"], "prerequisite_wait_seconds": sums["wait_prerequisite"], "download_wait_seconds": sums["wait_download"],
            "approval_wait_seconds": sums["wait_approval"], "attempts": self.attempts, "failures": self.failures, "interventions": [], "core_source_edits": 0,
            "undocumented_privileged_commands": 0, "builder_interventions": [], "support_contacts": [], "resources_owned": getattr(self, "owned_resources", []),
            "resources_preserved": getattr(self, "preserved", []), "verified_action": self.verified_action,
            "budget_result": {"ready_to_verified_within_30_minutes": r2v is not None and r2v <= 1800,
                              "active_human_within_10_minutes": "not measured: automated builder rehearsal (no human acted)" if self.a.run_class == "builder_rehearsal" else sums["active_human"] <= 600,
                              "counts_for_independent_acceptance": False if self.a.run_class == "builder_rehearsal" else None, "journey_completed": completed},
            "harness_commands": self.harness,
            "notes": "Harness commands start the stand-in customer application and inject the gateway failure; they are not installation steps.",
        }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--drostctl", required=True)
    ap.add_argument("--mcp", required=True, help="sentry-mcp for this host")
    ap.add_argument("--release", required=True)
    ap.add_argument("--trust-policy", required=True)
    ap.add_argument("--upgrade-release")
    ap.add_argument("--app", required=True, choices=sorted(APPS))
    ap.add_argument("--work", required=True)
    ap.add_argument("--operator", required=True)
    ap.add_argument("--run-class", default="builder_rehearsal", choices=["builder_rehearsal", "independent"])
    ap.add_argument("--run-id")
    ap.add_argument("--client-port", type=int, default=8543)
    ap.add_argument("--staging-port", type=int, default=18543)
    ap.add_argument("--control-port", type=int, default=19580)
    ap.add_argument("--platform-port", type=int, default=19180)
    ap.add_argument("--app-port", type=int, default=13000)
    ap.add_argument("--listen-host", default="0.0.0.0", help="host address of the front door's client listener")
    ap.add_argument("--revert-drill", action="store_true", help="revert the cutover, repeat the revert, cut over again (same port: --client-port equal to --app-port)")
    ap.add_argument("--subnet", default="10.213.92.0/28")
    ap.add_argument("--keep", action="store_true", help="leave the installation and application running")
    a = ap.parse_args()
    for f in ("drostctl", "mcp", "release", "trust_policy"):
        setattr(a, f, os.path.abspath(getattr(a, f)))
    if a.upgrade_release:
        a.upgrade_release = os.path.abspath(a.upgrade_release)
    if os.path.exists(a.work):
        sys.exit("work directory %s exists; each run uses a new one" % a.work)
    os.makedirs(a.work)
    run = Run(a)

    def interrupted(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    completed = False
    try:
        run.journey()
        completed = True
    except (Failed, KeyboardInterrupt, Exception) as e:  # noqa: BLE001
        run.check("journey_completed", False, "%s: %s" % (type(e).__name__, e))
        run.log.write(traceback.format_exc())
    finally:
        if not getattr(run, "owned_resources", None):
            run.owned_resources = run.owned()
        if not completed or not a.keep:
            if not run.state["removed"]:
                run.cleanup()
            elif not a.keep and run.state["app_up"]:
                run.docker("compose", "-p", run.app_project, "-f", os.path.join(a.work, "app", "compose.yaml"), "stop", check=False)
    ledger = run.ledger(completed)
    report = {"run_id": run.name, "passed": completed and all(c["passed"] for c in run.checks.values()), "checks": run.checks,
              "measured": {"ready_to_verified_seconds": ledger["ready_to_verified_seconds"], "observed_to_escalation_ms": getattr(run, "measured_escalation_ms", None),
                           "restoration_command_to_traffic_seconds": getattr(run, "restoration_seconds", None)}}
    json.dump(ledger, open(os.path.join(a.work, "ledger.json"), "w"), indent=1, default=str)
    json.dump(report, open(os.path.join(a.work, "report.json"), "w"), indent=1, default=str)
    print(json.dumps(report, indent=1, default=str))
    sys.exit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
