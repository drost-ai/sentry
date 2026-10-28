#!/usr/bin/env python3
"""E03 SC-16 residue scan: an installation's live secrets and seeded
evidence literals searched, byte for byte, in what it wrote.

Needles (never printed):
  --secrets DIR   every file under DIR: drost.sentry.local-key.v1 key files
                  contribute the key (base64, raw, hex); *.pw files their
                  content; DSN files their password; any other non-empty
                  file (tokens) its stripped content if >= 16 bytes;
                  *.sha256 verifier digests are their own kind (the
                  catalog stores them by design). Other JSON is skipped.
  --secret-file F one such file outside a secrets directory.
  --literal L=V   a seeded literal (label L).
Scan roots (--scan PATH, repeatable) are walked without following
symlinks; the needle source files themselves are skipped. Pattern scan:
private-key PEM headers, AWS access key IDs, DSNs carrying a password.
Output: JSON summary with hits as (path, needle kind, label).
"""
import argparse, base64, binascii, json, os, re, sys, urllib.parse

CHUNK = 8 << 20

def needles_from_secrets(root, out, sources):
    for dirpath, _, files in os.walk(root):
        for f in files:
            p = os.path.join(dirpath, f)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            needles_from_file(p, os.path.relpath(p, root), out, sources)

def needles_from_file(p, label, out, sources):
    f = os.path.basename(p)
    sources.add(os.path.realpath(p))
    data = open(p, "rb").read()
    try:
        doc = json.loads(data)
    except Exception:
        doc = None
    if isinstance(doc, dict) and doc.get("format") == "drost.sentry.local-key.v1":
        raw = base64.b64decode(doc["key"])
        out.append(("key_b64", label, doc["key"].encode()))
        out.append(("key_raw", label, raw))
        out.append(("key_hex", label, binascii.hexlify(raw)))
        return
    if doc is not None:
        return  # other JSON documents (grants, configs) are not secrets
    text = data.strip()
    if not text:
        return
    if b"://" in text and b"@" in text:
        u = urllib.parse.urlsplit(text.decode(errors="replace"))
        if u.password and len(u.password) >= 8:
            out.append(("dsn_password", label, u.password.encode()))
        return
    if f.endswith(".pw") or len(text) >= 16:
        if b"\n" in text or len(text) > 512:
            return  # structured file, not a single secret
        kind = "verifier_digest" if f.endswith(".sha256") else "pw" if f.endswith(".pw") else "token"
        out.append((kind, label, text))

PATTERNS = [
    ("pem_private_key", re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key_id", re.compile(rb"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("dsn_with_password", re.compile(rb"postgres(?:ql)?://[^:/\s\"']+:[^@\s\"']+@")),
]

def walk(root, excludes):
    """Files under a scan root; a root may be a file. A missing root is an
    error: a scan must never pass by reading nothing."""
    if os.path.isfile(root) and not os.path.islink(root):
        yield root
        return
    if not os.path.isdir(root):
        sys.exit("scan root %s is neither a file nor a directory" % root)
    for dirpath, dirs, fs in os.walk(root):
        dirs[:] = [d for d in dirs if os.path.join(dirpath, d) not in excludes]
        for f in fs:
            yield os.path.join(dirpath, f)

def scan(roots, needles, sources, excludes):
    hits, files, total = [], 0, 0
    maxlen = max([len(n[2]) for n in needles] + [64])
    for root in roots:
        for p in walk(root, excludes):
            if os.path.islink(p) or not os.path.isfile(p) or os.path.realpath(p) in sources:
                continue
            files += 1
            found = set()
            try:
                with open(p, "rb") as fh:
                    tail = b""
                    while True:
                        buf = fh.read(CHUNK)
                        if not buf:
                            break
                        total += len(buf)
                        win = tail + buf
                        for kind, label, n in needles:
                            if (kind, label) not in found and n in win:
                                found.add((kind, label))
                        for kind, rx in PATTERNS:
                            if (kind, "pattern") not in found and rx.search(win):
                                found.add((kind, "pattern"))
                        tail = win[-maxlen:]
            except OSError as e:
                hits.append({"path": p, "error": str(e)})
                continue
            for kind, label in sorted(found):
                hits.append({"path": p, "kind": kind, "label": label})
    return hits, files, total

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--secrets", action="append", default=[])
    ap.add_argument("--secret-file", action="append", default=[])
    ap.add_argument("--literal", action="append", default=[])
    ap.add_argument("--scan", action="append", default=[])
    ap.add_argument("--exclude", action="append", default=[])
    ap.add_argument("--name", default="scan")
    a = ap.parse_args()
    needles, sources = [], set()
    for s in a.secrets:
        needles_from_secrets(s, needles, sources)
    for f in a.secret_file:
        needles_from_file(f, os.path.basename(f), needles, sources)
    for lit in a.literal:
        label, _, value = lit.partition("=")
        needles.append(("literal", label, value.encode()))
    hits, files, total = scan(a.scan, needles, sources, set(a.exclude))
    kinds = {}
    for k, _, _ in needles:
        kinds[k] = kinds.get(k, 0) + 1
    json.dump({"name": a.name, "needles": kinds, "needle_sources": len(sources),
               "scan_roots": a.scan, "excluded": a.exclude, "files_scanned": files,
               "bytes_scanned": total, "hits": hits}, sys.stdout, indent=1)
    print()

if __name__ == "__main__":
    main()
