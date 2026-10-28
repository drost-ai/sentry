"""Latency, resource and capture envelope of an installed customer path
(E04 CP-15), measured from isolated client containers so the measurement
host's own network (a VPN, a proxy) cannot change it.

    python3 tests/preview/envelope.py --drostctl DROSTCTL --linux-drostctl LINUX_DROSTCTL \\
        --profile customer-profile.json --client-network NET --client-ip IP --ca CA [--client-cert C --client-key K] \\
        [--path /] [--count 400] [--concurrency 8] > envelope.json

It measures, with `drostctl probe -json` inside a container:
  - baseline: plaintext HTTP straight to the application service on its
    own Compose network (no Sentry);
  - through Sentry: HTTPS through the front door's client listener from a
    client container at a declared address on a client network;
sequentially and with concurrency, a new connection per request. During
the concurrent run it samples `docker stats` of the front door, gateway,
platform, restoration path and the application. It then checks that every
request sent through Sentry became local-durable evidence attributed to
the client container's address (no sampling, no loss), measures
observation-to-escalation for one attack-shaped request and takes the
applied/verified action timings from `drostctl install verify`. Numbers
from a development host are samples, not service levels.
"""

import argparse
import datetime
import json
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "clients", "python"))
from sentry_contract_client import SentryClient, read_token  # noqa: E402


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sh(*args, timeout=600):
    r = subprocess.run(list(args), capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError("%s: %s" % (" ".join(args[:4]), (r.stderr or r.stdout).strip()[-500:]))
    return r.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--drostctl", required=True)
    ap.add_argument("--linux-drostctl", required=True, help="drostctl built for linux and the engine's architecture")
    ap.add_argument("--profile", required=True)
    ap.add_argument("--client-network", required=True)
    ap.add_argument("--client-ip", required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--client-cert")
    ap.add_argument("--client-key")
    ap.add_argument("--path", default="/")
    ap.add_argument("--count", type=int, default=400)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--capture-wait", type=int, default=900, help="seconds to wait for every request to be local-durable")
    a = ap.parse_args()
    prof = json.load(open(a.profile))
    pdir = os.path.dirname(os.path.abspath(a.profile))
    state = prof["state_dir"] if os.path.isabs(prof["state_dir"]) else os.path.join(pdir, prof["state_dir"])
    inst, app = prof["installation"], prof["application"]
    reader = SentryClient("http://" + prof["platform"]["listen"], read_token(os.path.join(state, "secrets", "clients", "install-verifier.token")))

    def container(component):
        out = sh("docker", "ps", "--filter", "label=ai.drost.sentry.installation=" + inst, "--filter", "label=ai.drost.sentry.component=" + component, "--format", "{{.Names}}")
        return [n for n in out.split() if "canary" not in n][0]
    gateway = container("gateway")
    image = sh("docker", "inspect", gateway, "--format", "{{.Config.Image}}").strip()
    app_container = sh("docker", "ps", "--filter", "label=com.docker.compose.project=" + app["compose_project"], "--filter", "label=com.docker.compose.service=" + app["service"], "--format", "{{.Names}}").split()[0]
    watched = {"frontdoor": container("frontdoor"), "restoration": container("restoration"), "gateway": gateway, "platform": container("platform"), "application": app_container}

    def probe(network, url, connect, count, conc, ip=None, tls=True):
        args = ["docker", "run", "--rm", "--network", network, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "--user", "%d:%d" % (os.getuid(), os.getgid()),
                "--label", "ai.drost.sentry.installation=" + inst, "--label", "ai.drost.sentry.component=envelope-client",
                "-v", os.path.abspath(a.linux_drostctl) + ":/drostctl:ro"]
        if ip:
            args += ["--ip", ip]
        cmd = ["/drostctl", "probe", "-url", url, "-connect", connect, "-count", str(count), "-concurrency", str(conc), "-json"]
        if tls:
            args += ["-v", os.path.abspath(a.ca) + ":/ca.pem:ro"]
            cmd += ["-ca", "/ca.pem"]
            if a.client_cert:
                args += ["-v", os.path.abspath(a.client_cert) + ":/client.crt:ro", "-v", os.path.abspath(a.client_key) + ":/client.key:ro"]
                cmd += ["-cert", "/client.crt", "-key", "/client.key"]
        return json.loads(sh(*(args + [image] + cmd)).strip().splitlines()[-1])

    def stats():
        out = sh("docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}", *watched.values())
        res = {}
        for line in out.strip().splitlines():
            name, cpu, mem = line.split("\t")
            role = [k for k, v in watched.items() if v == name][0]
            res[role] = {"cpu_percent": float(cpu.rstrip("%")), "memory": mem.split(" / ")[0]}
        return res

    authority = app["hostname"] + ("" if app["client_port"] == 443 else ":%d" % app["client_port"])
    through = "https://" + authority + a.path
    direct = "http://%s:%d%s" % (app["service"], app["port"], a.path)
    report = {"format": "drost.sentry.envelope-run.v1", "installation": inst, "at": iso(time.time()),
              "environment": json.loads(subprocess.run([a.drostctl, "discover", "-json"], capture_output=True, text=True).stdout or "{}").get("host"),
              "request": {"path": a.path, "count": a.count, "concurrency": a.concurrency, "new_connection_per_request": True},
              "idle_stats": stats()}
    report["baseline_direct_sequential"] = probe(app["network"], direct, "%s:%d" % (app["service"], app["port"]), a.count // 4, 1, tls=False)
    report["baseline_direct_concurrent"] = probe(app["network"], direct, "%s:%d" % (app["service"], app["port"]), a.count, a.concurrency, tls=False)
    # Every request through Sentry from here on must become evidence.
    since = time.time() - 1
    report["sentry_sequential"] = probe(a.client_network, through, app["hostname"] + ":8443", a.count // 4, 1, ip=a.client_ip)

    # The concurrent run, sampled for resources.
    samples, done = [], threading.Event()

    def sampler():
        while not done.is_set():
            try:
                samples.append(stats())
            except Exception:  # noqa: BLE001
                pass
    th = threading.Thread(target=sampler, daemon=True)
    th.start()
    report["sentry_concurrent"] = probe(a.client_network, through, app["hostname"] + ":8443", a.count, a.concurrency, ip=a.client_ip)
    done.set()
    th.join(timeout=30)
    report["load_stats_samples"] = samples
    if samples:
        report["load_stats_peak"] = {role: {"cpu_percent": max(s[role]["cpu_percent"] for s in samples if role in s)} for role in watched}
    sent = report["sentry_sequential"]["count"] + report["sentry_concurrent"]["count"]
    expected = sent - report["sentry_sequential"]["errors"] - report["sentry_concurrent"]["errors"]

    def parse(t):
        t = t.rstrip("Z")
        head, _, frac = t.partition(".")
        return datetime.datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp() + float("0." + (frac or "0")[:6])

    def captured():
        obs, after = [], None
        while True:
            q = {"since": iso(since), "limit": 200}
            if after:
                q["after"] = after
            page = reader.query_observations(prof["target"]["id"], **q)
            obs += [o for o in page["observations"] if (o.get("source") or {}).get("client_ip") == a.client_ip]
            after = page.get("next")
            if not after:
                return obs
    load_end = time.time()
    deadline = load_end + a.capture_wait
    obs = captured()
    while (len(obs) < expected or any((o.get("durability") or {}).get("state") != "local_durable" for o in obs)) and time.time() < deadline:
        time.sleep(2)
        obs = captured()
    drained = time.time() - load_end
    lags = sorted(parse(o["durability"]["local_durable_at"]) - parse(o["observed_at"]) for o in obs if (o.get("durability") or {}).get("local_durable_at"))
    pick = lambda q: round(lags[min(len(lags) - 1, int(q * len(lags)))], 3) if lags else None
    complete = sum(1 for o in obs if (o.get("completeness") or {}).get("status") == "complete")
    report["capture"] = {"requests_answered_through_sentry": expected, "observations_from_the_client": len(obs),
                         "local_durable": sum(1 for o in obs if (o.get("durability") or {}).get("state") == "local_durable"),
                         "whole_payload_complete": complete, "all_captured": len(obs) == expected and complete == expected,
                         "seconds_after_load_until_all_local_durable": round(drained, 1),
                         "observed_to_local_durable_s": {"p50": pick(0.5), "p95": pick(0.95), "max": pick(1.0)}}

    # Observation to escalation for one attack-shaped request.
    cursor = ""
    while True:
        page = reader.events(cursor=cursor, limit=500)
        cursor = page["next_cursor"]
        if not page["events"]:
            break
    probe(a.client_network, through.rstrip("/") + "/?q=envelope;cat%20/etc/passwd&n=" + str(int(time.time())), app["hostname"] + ":8443", 1, 1, ip=a.client_ip)
    esc = None
    deadline = time.time() + 60
    while esc is None and time.time() < deadline:
        page = reader.events(cursor=cursor, limit=100, wait=5, types=["escalation.raised", "incident.revised"], target=prof["target"]["id"])
        for e in page["events"]:
            if e["type"] == "escalation.raised":
                esc = e.get("data")
            elif esc is None:
                esc = {"incident_revised_without_escalation": e.get("data")}
        cursor = page["next_cursor"]
    report["observation_to_escalation"] = esc

    r = subprocess.run([a.drostctl, "install", "verify", "-profile", a.profile], capture_output=True, text=True)
    v = json.loads(r.stdout[r.stdout.find("{"):]) if "{" in r.stdout else {}
    report["action_timings"] = v.get("timings")
    report["verify_passed"] = r.returncode == 0
    report["sentry_added_p50_ms"] = round(report["sentry_sequential"]["p50_ms"] - report["baseline_direct_sequential"]["p50_ms"], 3)
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
