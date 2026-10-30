"""E05 sensor conformance driver: ground truth against public API evidence.

Creates harmless pods of its own (label e05-conformance=<run>) in one bound
namespace of a target, performs known actions, records the source ground
truth (what was done, where and when, from the driver's side) and then
reads the platform's sensor evidence through the public HTTP API only. Each
expected event is scored in a matrix:

  process   exec and exit of known binaries with exit status 0 and 3
  file      a write, a read, a refused read (EACCES) and a rename under the
            file policy's scratch directory
  flow      a cross-node connection to a pod IP, the same through a Service
            (the socket's view: the Service address under kube-proxy, the
            chosen backend under socket-level load balancing), a same-node
            connection, and the server's accepts
  log       known stdout lines, a line longer than the CRI split (partial
            P fragments) and enough bytes to rotate the container log at
            least once: every written byte is accounted for in order
  audit     an exec request into the pod, a Secret read and a RoleBinding
            change in the namespace, each with its stages
  isolation the same actions in an unbound namespace never appear
  inventory the pods' added and running revisions

It never alters workloads it did not create; it leaves its pods, Secret,
Role and RoleBinding (all labelled) for the operator's cleanup and prints
the exact command. The JSON report holds identifiers, counts, times and
results only: no source bytes, log content or audit originals.

Nested shared-kernel nodes (kind) are reported as such: they prove event
paths on a real kernel and runtime, not node isolation or reboot.
"""

import argparse
import calendar
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from sentry_contract_client import SentryClient, read_token  # noqa: E402

BUSYBOX = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"


def ts(s):
    """RFC 3339 with up to nanoseconds as epoch seconds."""
    m = re.fullmatch(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)", s)
    v = calendar.timegm(tuple(int(m.group(i)) for i in range(1, 7)))
    if m.group(8) != "Z":
        sign = 1 if m.group(8)[0] == "+" else -1
        v -= sign * (int(m.group(8)[1:3]) * 3600 + int(m.group(8)[4:6]) * 60)
    return v + (float(m.group(7)) if m.group(7) else 0.0)


def holds(obj, needle):
    """Whether any string in a JSON value holds needle, as text or as
    base64-encoded bytes."""
    import base64
    import binascii
    if isinstance(obj, dict):
        return any(holds(v, needle) for v in obj.values())
    if isinstance(obj, list):
        return any(holds(v, needle) for v in obj)
    if isinstance(obj, str):
        if needle.decode() in obj:
            return True
        try:
            return needle in base64.b64decode(obj, validate=True)
        except (binascii.Error, ValueError):
            return False
    return False


def rfc(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%06dZ" % int((t % 1) * 1e6)


class Driver:
    def __init__(self, args):
        self.a = args
        self.run = args.run_id
        # Residue markers: written where only raw custody may hold them.
        self.marker = "e05c-residue-" + args.run_id + "-" + os.urandom(6).hex()
        self.client = SentryClient(args.platform, read_token(args.token))
        if args.ca:
            import ssl
            import urllib.request
            ctx = ssl.create_default_context(cafile=args.ca)
            self.client._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
        self.kube = [args.kubectl, "--kubeconfig", args.kubeconfig]
        if args.context:
            self.kube += ["--context", args.context]
        self.truth = []
        self.matrix = []
        self.report = {"format": "drost.sentry.e05-conformance.v1", "run": self.run, "target": args.target, "namespace": args.namespace,
                       "unbound_namespace": args.other_namespace, "nodes": [args.node_a, args.node_b], "environment": args.environment,
                       "ground_truth": self.truth, "matrix": self.matrix}

    # --- Kubernetes side (owned objects only) ------------------------------

    def kubectl(self, *args, data=None, check=True):
        r = subprocess.run(self.kube + list(args), input=data, capture_output=True)
        if check and r.returncode != 0:
            raise RuntimeError("kubectl %s: %s" % (" ".join(args[:3]), r.stderr.decode()[-300:]))
        return r.stdout.decode()

    def labels(self):
        return {"e05-conformance": self.run}

    def pod(self, ns, name, node, script, scratch=False, port=None):
        spec = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns, "labels": dict(self.labels(), app=name)},
                "spec": {"nodeName": node, "restartPolicy": "Never", "terminationGracePeriodSeconds": 1,
                         "securityContext": {"runAsUser": 1000, "runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                         "containers": [{"name": "c", "image": BUSYBOX, "command": ["/bin/busybox", "sh", "-c", script],
                                         "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                                         "resources": {"limits": {"cpu": "500m", "memory": "64Mi"}}}]}}
        if scratch:
            spec["spec"]["volumes"] = [{"name": "scratch", "emptyDir": {}}]
            spec["spec"]["containers"][0]["volumeMounts"] = [{"name": "scratch", "mountPath": self.a.scratch}]
        if port:
            spec["spec"]["containers"][0]["ports"] = [{"containerPort": port}]
        self.kubectl("apply", "-f", "-", data=json.dumps(spec).encode())

    def info(self, ns, name):
        o = json.loads(self.kubectl("-n", ns, "get", "pod", name, "-o", "json"))
        return {"uid": o["metadata"]["uid"], "ip": o["status"].get("podIP"), "node": o["spec"]["nodeName"], "phase": o["status"].get("phase")}

    def wait(self, ns, name, cond="condition=Ready", timeout=120):
        self.kubectl("-n", ns, "wait", "--for=" + cond, "pod/" + name, "--timeout=%ds" % timeout)

    def note(self, case, what, **detail):
        self.truth.append(dict({"case": case, "what": what, "at": rfc(time.time())}, **detail))

    # --- Ground truth ---------------------------------------------------------

    def act(self):
        a, ns, other = self.a, self.a.namespace, self.a.other_namespace
        self.start = time.time()
        # Server on node B (httpd), clients on A (cross-node) and B (same node),
        # a Service in front of the server.
        srv = "e05c-srv-" + self.run
        self.pod(ns, srv, a.node_b, "mkdir -p /tmp/www && echo ok > /tmp/www/index.html && /bin/busybox httpd -f -p 8080 -h /tmp/www", port=8080)
        svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": srv, "namespace": ns, "labels": self.labels()},
               "spec": {"selector": {"app": srv}, "ports": [{"port": 80, "targetPort": 8080}]}}
        self.kubectl("apply", "-f", "-", data=json.dumps(svc).encode())
        self.wait(ns, srv)
        server = self.info(ns, srv)
        vip = self.kubectl("-n", ns, "get", "svc", srv, "-o", "jsonpath={.spec.clusterIP}").strip()
        self.objects = {"server": srv}
        # The worker on node A: processes with known exit codes, scratch file
        # operations, connections; it waits 20 s first so its pod is known.
        work = "e05c-work-" + self.run
        sd = a.scratch.rstrip("/")
        script = (f"sleep 20; /bin/true; /bin/sh -c 'exit 3'; /bin/echo argv-{self.marker} > /dev/null; "
                  f"echo e05c > {sd}/f-{self.run}; cat {sd}/f-{self.run} > /dev/null; "
                  f"echo locked > {sd}/l-{self.run}; chmod 000 {sd}/l-{self.run}; cat {sd}/l-{self.run} 2>/dev/null; "
                  f"mv {sd}/f-{self.run} {sd}/g-{self.run}; "
                  f"wget -q -O /dev/null http://{server['ip']}:8080/; wget -q -O /dev/null http://{vip}:80/; "
                  "sleep 30")
        self.pod(ns, work, a.node_a, script, scratch=True)
        # The same-node client on node B.
        near = "e05c-near-" + self.run
        self.pod(ns, near, a.node_b, f"sleep 20; wget -q -O /dev/null http://{server['ip']}:8080/; sleep 30")
        # The log writer: known lines, one long line (> 16 KiB, split by the
        # runtime into P fragments) and enough bytes to rotate the log.
        logw = "e05c-log-" + self.run
        line = "x" * 999
        self.log_bytes = a.log_mib * 1024 * 1024
        # kubelet checks log sizes every 10 s: three chunks 20 s apart each
        # exceed the 10 MiB rotation size, so the log rotates between them.
        chunk = self.log_bytes // 1000 // 3
        writes = "; sleep 20; ".join(f"i=0; while [ $i -lt {chunk} ]; do echo $L; i=$((i+1)); done" for _ in range(3))
        self.log_bytes = chunk * 3 * 1000
        self.pod(ns, logw, a.node_a, f"sleep 20; echo e05c-first; echo log-{self.marker}; head -c 40000 /dev/zero | tr '\\000' 'L'; echo; "
                                     f"L={line}; {writes}; echo e05c-last; sleep 30")
        # The unbound namespace does the same process and connection.
        iso = "e05c-iso-" + self.run
        self.pod(other, iso, a.node_a, f"sleep 20; /bin/true; wget -q -O /dev/null http://{server['ip']}:8080/; sleep 30")
        for n in (work, near, logw):
            self.wait(ns, n)
        self.wait(other, iso)
        self.pods = {k: self.info(ns, n) for k, n in (("work", work), ("near", near), ("log", logw), ("server", srv))}
        self.pods["iso"] = self.info(other, iso)
        self.note("process", "/bin/true (status 0) and /bin/sh -c 'exit 3' in the worker", pod=work, node=a.node_a, at_offset_s=20)
        self.note("file", "write, read, refused read (mode 000, uid 1000) and rename under " + sd, pod=work)
        self.note("flow", "cross-node to the server pod, through the Service VIP, and same-node to the server", server_ip=server["ip"], vip=vip,
                  client_node=a.node_a, server_node=a.node_b)
        # CRI fragments carry a line's content without the newline the
        # runtime strips.
        self.note("log", "e05c-first, a 40,000-byte line, %d 999-byte lines, e05c-last" % (self.log_bytes // 1000), bytes_written=10 + len("log-" + self.marker) + 40000 + (self.log_bytes // 1000) * 999 + 9)
        # Audit: an exec request, a Secret read, a RoleBinding change.
        time.sleep(25)
        self.kubectl("-n", ns, "exec", work, "--", "/bin/true", check=False)
        self.note("audit", "pods/exec into the worker", pod=work)
        sec = "e05c-secret-" + self.run
        self.kubectl("-n", ns, "create", "secret", "generic", sec, "--from-literal=k=secret-" + self.marker)
        self.kubectl("-n", ns, "label", "secret", sec, "e05-conformance=" + self.run)
        self.kubectl("-n", ns, "get", "secret", sec, "-o", "name")
        self.note("audit", "Secret create and get", secret=sec)
        role = "e05c-role-" + self.run
        self.kubectl("-n", ns, "create", "role", role, "--verb=get", "--resource=configmaps")
        self.kubectl("-n", ns, "create", "rolebinding", role, "--role=" + role, "--serviceaccount=%s:default" % ns)
        for kind in ("role", "rolebinding"):
            self.kubectl("-n", ns, "label", kind, role, "e05-conformance=" + self.run)
        self.note("audit", "Role and RoleBinding create", role=role)
        self.objects.update({"work": work, "near": near, "log": logw, "iso": iso, "secret": sec, "role": role})
        # Let the pods finish and the evidence settle.
        for n in (work, near, logw):
            self.wait(ns, n, "jsonpath={.status.phase}=Succeeded", 240)
        time.sleep(self.a.settle)
        self.end = time.time()

    # --- Evidence side (public API only) --------------------------------------

    def records(self, **flt):
        return list(self.client.iter_sensor(self.a.target, limit=500, since=rfc(self.start - 5), until=rfc(self.end + 5), **flt))

    def expect(self, case, name, ok, **detail):
        self.matrix.append(dict({"case": case, "expect": name, "pass": bool(ok)}, **detail))
        print(("PASS " if ok else "FAIL ") + case + ": " + name + (" " + json.dumps(detail, sort_keys=True) if detail else ""))

    def latency(self, recs):
        d = sorted((ts(r["durability"]["local_durable_at"]) - ts(r["times"]["occurred_at"])) * 1000 for r in recs
                   if r["durability"].get("local_durable_at") and r["times"].get("occurred_at") and not r["times"].get("occurred_is_call_entry"))
        return {"n": len(d), "p95_ms": round(d[min(len(d) - 1, int(0.95 * (len(d) - 1) + 0.5))], 1)} if d else None

    def score(self):
        P = self.pods
        work = self.records(pod_uid=P["work"]["uid"])
        procs = [r for r in work if r["kind"] in ("process_exec", "process_exit")]
        execs = {r["process"].get("binary") for r in procs if r["kind"] == "process_exec"}
        exits = [r for r in procs if r["kind"] == "process_exit"]
        self.expect("process", "exec of /bin/true and /bin/sh", {"/bin/true", "/bin/sh"} <= execs, binaries=sorted(b for b in execs if b))
        statuses = sorted({r["process"].get("status") for r in exits if r["process"].get("binary") in ("/bin/true", "/bin/sh") and r["process"].get("outcome_known")})
        self.expect("process", "exit status 0 and 3", 0 in statuses and 3 in statuses, statuses=statuses)
        self.expect("process", "exec and exit share the exec ID", all(any(e["process"]["exec_id"] == x["process"]["exec_id"] for e in procs if e["kind"] == "process_exec")
                                                                       for x in exits if x["process"].get("binary") == "/bin/true"))
        files = [r for r in work if r["kind"] == "file_access"]
        sd = self.a.scratch.rstrip("/")
        f, g, lk = f"{sd}/f-{self.run}", f"{sd}/g-{self.run}", f"{sd}/l-{self.run}"
        self.expect("file", "write and read of the scratch file", any(r["file"]["path"] == f and r["file"].get("access") in ("write", "read_write") for r in files)
                    and any(r["file"]["path"] == f and r["file"].get("access") == "read" for r in files))
        refused = [r for r in files if r["file"]["path"] == lk and r["file"]["result"] == "refused"]
        self.expect("file", "refused read with EACCES", refused and refused[0]["file"].get("errno") == 13, errno=refused[0]["file"].get("errno") if refused else None)
        renames = [r for r in files if r["file"]["operation"] == "rename"]
        self.expect("file", "rename names both paths", any(r["file"]["path"] == f and r["file"].get("new_path") == g for r in renames),
                    renames=[(r["file"]["path"], r["file"].get("new_path"), r["file"]["result"]) for r in renames][:3])
        socks = [r for r in work if r["kind"] == "socket_event"]
        srv_ip = P["server"]["ip"]
        vip = [t for t in self.truth if t["case"] == "flow"][0]["vip"]
        self.expect("flow", "cross-node connect to the server pod", any(r["socket"]["semantics"] == "connect_attempt" and r["socket"]["remote_addr"] == srv_ip and r["socket"]["remote_port"] == 8080 for r in socks))
        connects = [r for r in socks if r["socket"]["semantics"] == "connect_attempt"]
        if self.a.service_lb == "kube-proxy":
            # kube-proxy translates after the connect: the socket holds the VIP.
            self.expect("flow", "connect through the Service holds the VIP (kube-proxy, pre-NAT)", any(r["socket"]["remote_addr"] == vip and r["socket"]["remote_port"] == 80 for r in connects))
        else:
            # Socket-level load balancing translates at connect: the socket
            # holds the chosen backend and never the VIP.
            self.expect("flow", "connect through the Service holds the backend (socket LB), never the VIP",
                        sum(1 for r in connects if r["socket"]["remote_addr"] == srv_ip and r["socket"]["remote_port"] == 8080) >= 2 and not any(r["socket"]["remote_addr"] == vip for r in connects))
        near = self.records(pod_uid=P["near"]["uid"], kinds=["socket_event"])
        self.expect("flow", "same-node connect", any(r["socket"]["semantics"] == "connect_attempt" and r["socket"]["remote_addr"] == srv_ip for r in near))
        server = self.records(pod_uid=P["server"]["uid"], kinds=["socket_event"])
        accepts = [r for r in server if r["socket"]["semantics"] == "accept"]
        # A dual-stack listener holds IPv4 peers as IPv4-mapped IPv6
        # addresses (::ffff:a.b.c.d); the records keep the kernel's view.
        peers = {r["socket"]["remote_addr"].removeprefix("::ffff:") for r in accepts}
        self.expect("flow", "server accepts from both clients", P["work"]["ip"] in peers and P["near"]["ip"] in peers, accepts=len(accepts))
        logs = self.records(pod_uid=P["log"]["uid"], kinds=["log_fragment"])
        logs.sort(key=lambda r: (r["log"].get("generation") or "", r["log"].get("offset") or 0))
        written = [t for t in self.truth if t["case"] == "log"][0]["bytes_written"]
        got = sum(r["log"]["bytes"] for r in logs if r["log"]["stream"] == "stdout")
        gens = {r["log"].get("generation") for r in logs}
        partial = [r for r in logs if r["log"].get("tag") == "P"]
        self.expect("log", "every written stdout byte is in a fragment", got == written, written=written, fragments_bytes=got)
        self.expect("log", "the long line arrives as P fragments", len(partial) >= 2, partial=len(partial))
        self.expect("log", "rotation: more than one log generation", len(gens) >= 2, generations=len(gens))
        audits = self.records(kinds=["k8s_audit"])
        def audit(pred):
            return [r for r in audits if pred(r["audit"])]
        ex = audit(lambda x: x["object"].get("resource") == "pods" and x["object"].get("subresource") == "exec" and x["object"].get("name") == self.objects["work"])
        self.expect("audit", "pods/exec request with its stages", ex, stages=sorted({r["audit"]["stage"] for r in ex}))
        sec = audit(lambda x: x["object"].get("resource") == "secrets" and x["object"].get("name") == self.objects["secret"] and x["verb"] == "get")
        self.expect("audit", "Secret get", sec, stages=sorted({r["audit"]["stage"] for r in sec}))
        rb = audit(lambda x: x["object"].get("resource") == "rolebindings" and x["verb"] == "create")
        self.expect("audit", "RoleBinding create", rb)
        iso = self.records(pod_uid=P["iso"]["uid"])
        isons = [r for r in self.records(kinds=["process_exec"]) if (r.get("workload") or {}).get("namespace") == self.a.other_namespace]
        self.expect("isolation", "nothing from the unbound namespace", not iso and not isons, records=len(iso) + len(isons))
        inv = self.records(kinds=["inventory_revision"])
        mine = {r["inventory"]["uid"] for r in inv if r["inventory"]["uid"] in {p["uid"] for k, p in P.items() if k != "iso"}}
        self.expect("inventory", "revisions of every bound pod", len(mine) == 4, pods=len(mine))
        self.report["latency_occurred_to_durable"] = {"process": self.latency(procs), "file": self.latency(files), "flow": self.latency(socks), "log": self.latency(logs)}
        # Residue: no projection of the window and no agent log holds a
        # marker (raw custody may, behind evidence.raw_read).
        projected = json.dumps(self.records()) + json.dumps([self.client.sensor_observation(r["evidence_id"]) for r in audits[:50]])
        agent_logs = ""
        for line in self.kubectl("-n", self.a.sensor_namespace, "get", "pods", "-o", "name").split():
            agent_logs += self.kubectl("-n", self.a.sensor_namespace, "logs", line, "--since=30m", check=False)
        self.expect("residue", "no marker in projections or agent logs", self.marker not in projected and self.marker not in agent_logs,
                    projected_bytes=len(projected), agent_log_bytes=len(agent_logs))
        # Positive control: the marker did reach custody (an audited raw read).
        first = sorted(logs, key=lambda r: r["times"].get("occurred_at") or "")[:3]
        raws = [self.client.sensor_raw_access(r["evidence_id"], "E05 conformance residue control") for r in first]
        self.expect("residue", "the marker is in raw custody (audited read)", any(holds(x, ("log-" + self.marker).encode()) for x in raws), fragments_read=len(first))
        cov = self.client.sensor_coverage(self.a.target)
        self.report["coverage"] = {(s.get("node_name") or "cluster"): {p["plane"]: p["state"] for p in s["planes"]} for s in cov["sources"]}

    def main(self):
        self.act()
        self.score()
        self.report["window"] = {"start": rfc(self.start), "end": rfc(self.end)}
        self.report["result"] = "pass" if self.matrix and all(m["pass"] for m in self.matrix) else "fail"
        self.report["cleanup"] = ("kubectl -n %s delete pod,service,secret,role,rolebinding -l e05-conformance=%s; kubectl -n %s delete pod -l e05-conformance=%s"
                                  % (self.a.namespace, self.run, self.a.other_namespace, self.run))
        if self.a.report:
            with open(self.a.report, "w", encoding="utf-8") as fh:
                json.dump(self.report, fh, indent=2, sort_keys=True)
        print("RESULT", self.report["result"])
        print("CLEANUP (owned objects, run only with the owner's approval):", self.report["cleanup"])
        return 0 if self.report["result"] == "pass" else 1


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--platform", required=True)
    p.add_argument("--ca")
    p.add_argument("--token", required=True, help="owner-only token file of a principal with projected read on the target")
    p.add_argument("--target", required=True)
    p.add_argument("--namespace", required=True, help="a namespace bound to the target")
    p.add_argument("--other-namespace", required=True, help="an existing namespace not bound to any target")
    p.add_argument("--node-a", required=True)
    p.add_argument("--node-b", required=True)
    p.add_argument("--scratch", required=True, help="a directory the file observation policy watches (mounted as emptyDir)")
    p.add_argument("--service-lb", choices=["kube-proxy", "socket"], default="kube-proxy",
                   help="how the dataplane translates Service addresses: kube-proxy (after connect) or socket (at connect, e.g. Cilium kube-proxy replacement)")
    p.add_argument("--sensor-namespace", default="drost-sentry-sensor", help="where the sensor agents run (their logs are checked for residue)")
    p.add_argument("--kubectl", default="kubectl")
    p.add_argument("--kubeconfig", required=True)
    p.add_argument("--context")
    p.add_argument("--run-id", default=time.strftime("%H%M%S"))
    p.add_argument("--log-mib", type=int, default=36, help="log bytes to write in three chunks, each above kubelet's 10 MiB rotation size")
    p.add_argument("--settle", type=int, default=20)
    p.add_argument("--environment", required=True, help="what the nodes are, e.g. 'kind 1.36.4, shared kernel 6.8 (nested)'")
    p.add_argument("--report")
    return Driver(p.parse_args()).main()


if __name__ == "__main__":
    sys.exit(main())
