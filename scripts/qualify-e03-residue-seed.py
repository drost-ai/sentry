#!/usr/bin/env python3
"""E03 SC-16: seed unique literals through a running installation's gateway,
wait until their evidence is archive-committed, read it back (audited),
and write the literals for the residue scan.

Usage: qualify-e03-residue-seed.py STATE_DIR GATEWAY_URL PLATFORM_URL OUT_JSON

The target is the profiles' demo-web; the reader client's token is read
from STATE_DIR/secrets/clients/reader.token. Then run
qualify-e03-residue-scan.py with --literal NAME=VALUE for each literal in
OUT_JSON.
"""
import hashlib, json, os, secrets, sys, time, urllib.request

state, gw, plat, out = sys.argv[1:5]
tag = secrets.token_hex(6)
lit = {
    "uri": "SC16URI" + tag,
    "header": "SC16HDR" + tag,
    "body": "SC16BODY" + tag,
    "response": "SC16RESP" + tag,
}
body = ("secret=" + lit["body"]).encode()
lit["body_sha256"] = hashlib.sha256(body).hexdigest()
token = open(os.path.join(state, "secrets", "clients", "reader.token")).read().strip()
since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 2))

def call(method, url, data=None, headers=None, auth=False):
    h = dict(headers or {})
    if auth:
        h["Authorization"] = "Bearer " + token
    if isinstance(data, (dict, list)):
        data = json.dumps(data).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.status, r.read()

s1, _ = call("POST", f"{gw}/api/search?q={lit['uri']}", body,
             {"X-SC16-Note": lit["header"], "X-Fixture-Marker": "sc16-seed-1", "Content-Type": "application/x-www-form-urlencoded"})
s2, echoed = call("GET", f"{gw}/api/echo?msg={lit['response']}", None, {"X-Fixture-Marker": "sc16-seed-2"})
assert s1 == 200 and s2 == 200 and lit["response"].encode() in echoed, (s1, s2)

ids, committed, deadline = [], {}, time.time() + 180
while time.time() < deadline:
    _, page = call("POST", f"{plat}/v1/observations/query", {"target": "demo-web", "since": since, "limit": 50}, auth=True)
    obs = [o for o in json.loads(page)["observations"] if o.get("http")]
    ids = [o["evidence_id"] for o in obs]
    for i in ids:
        _, c = call("GET", f"{plat}/v1/evidence/{i}/custody", auth=True)
        c = json.loads(c)
        if (c.get("archive") or {}).get("committed_at"):
            committed[i] = c["archive"]["committed_at"]
    if len(ids) >= 2 and len(committed) == len(ids):
        break
    time.sleep(2)

found = {}
for i in ids:
    _, raw = call("POST", f"{plat}/v1/evidence/{i}/access", {"reason": "SC-16 residue scan: confirm seeded literals were captured"}, auth=True)
    text = raw.decode(errors="replace")
    for k in ("uri", "header", "response"):
        if lit[k] in text:
            found[k] = True
    if lit["body_sha256"] in text:
        found["body_sha256"] = True
json.dump({"tag": tag, "literals": lit, "evidence_ids": ids, "archive_committed": committed,
           "captured_in_raw_records": sorted(found), "requests": [s1, s2]}, open(out, "w"), indent=1)
print(json.dumps({"evidence": len(ids), "committed": len(committed), "captured": sorted(found)}))
