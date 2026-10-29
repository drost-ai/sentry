"""Application behavior checks of the preview conformance driver: each
exercises the unmodified upstream application through the customer path
(front door, Sentry gateway) and observes the result at the application
itself. No Sentry internals are read here."""

import hashlib
import json
import os
import re
import threading
import time
import urllib.parse

from apphttp import basic, cookie_header, cookies, multipart, path_of


def _check(results, name, ok, detail=""):
    results[name] = {"passed": bool(ok), "detail": detail}
    return ok


def gitea(ep, user, password):
    """Sessions and authentication, API, upload and download, link
    generation from Host and scheme."""
    r = {}
    auth = {"Authorization": basic(user, password)}
    st, _, body, _ = ep.request("GET", "/api/v1/version")
    _check(r, "api_version", st == 200 and b"version" in body, body[:80].decode(errors="replace"))
    st, _, body, _ = ep.request("GET", "/api/v1/user", headers=auth)
    _check(r, "api_basic_auth", st == 200 and json.loads(body).get("login") == user, "GET /api/v1/user -> %d" % st)
    st, _, _, _ = ep.request("GET", "/api/v1/user")
    _check(r, "api_requires_auth", st in (401, 403), "anonymous GET /api/v1/user -> %d" % st)
    # Form login with CSRF and a session cookie.
    st, h, body, sc = ep.request("GET", "/user/login")
    jar = cookies(sc)
    m = re.search(rb'name="_csrf" value="([^"]+)"', body) or re.search(rb'"csrfToken":\s*"([^"]+)"', body) or re.search(rb'<meta name="_csrf" content="([^"]+)"', body)
    csrf = m.group(1).decode() if m else jar.get("_csrf", "")
    form = urllib.parse.urlencode({"_csrf": csrf, "user_name": user, "password": password}).encode()
    st, h, _, sc = ep.request("POST", "/user/login", body=form, headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie_header(jar)})
    jar = cookies(sc, jar)
    loc = h.get("location", "")
    _check(r, "session_login", st in (302, 303) and "i_like_gitea" in jar, "POST /user/login -> %d, location %s" % (st, loc))
    st, _, body, _ = ep.request("GET", "/user/settings", headers={"Cookie": cookie_header(jar)})
    _check(r, "session_authenticated_page", st == 200 and user.encode() in body, "GET /user/settings with the session -> %d" % st)
    st, _, _, _ = ep.request("GET", "/user/settings")
    _check(r, "session_required", st in (302, 303, 401, 403), "GET /user/settings without the session -> %d" % st)
    # API write, upload and download.
    repo = "conformance-" + os.urandom(4).hex()
    st, _, body, _ = ep.request("POST", "/api/v1/user/repos", body=json.dumps({"name": repo, "auto_init": True}).encode(), headers={**auth, "Content-Type": "application/json"})
    _check(r, "api_create_repository", st == 201, "POST /api/v1/user/repos -> %d" % st)
    st, _, body, _ = ep.request("POST", "/api/v1/repos/%s/%s/releases" % (user, repo), body=json.dumps({"tag_name": "v1", "name": "v1"}).encode(), headers={**auth, "Content-Type": "application/json"})
    rel = json.loads(body).get("id") if st == 201 else None
    blob = os.urandom(512 * 1024)
    data, ctype = multipart("attachment", "blob.bin", blob)
    st, _, body, _ = ep.request("POST", "/api/v1/repos/%s/%s/releases/%s/assets?name=blob.bin" % (user, repo, rel), body=data, headers={**auth, "Content-Type": ctype}, timeout=60)
    asset = json.loads(body) if st == 201 else {}
    _check(r, "upload", st == 201 and asset.get("size") == len(blob), "release asset upload -> %d, %s bytes" % (st, asset.get("size")))
    url = asset.get("browser_download_url", "")
    u = urllib.parse.urlsplit(url)
    _check(r, "links_use_host_and_scheme", u.scheme == "https" and u.netloc == ep.authority, "download link %s" % url)
    st, _, got, _ = ep.request("GET", path_of(url), headers=auth, timeout=60)
    _check(r, "download", st == 200 and hashlib.sha256(got).digest() == hashlib.sha256(blob).digest(), "download -> %d, digest %s" % (st, "equal" if got == blob else "different"))
    return r


def ntfy(ep, user, password):
    """Tokens, publish/poll API, attachments, and streaming subscriptions
    (newline-delimited JSON, server-sent events, WebSocket)."""
    r = {}
    st, _, body, _ = ep.request("GET", "/v1/health")
    _check(r, "health", st == 200 and b"healthy" in body, body[:60].decode(errors="replace"))
    topic = "qual-" + os.urandom(4).hex()
    st, _, _, _ = ep.request("GET", "/%s/json?poll=1" % topic)
    _check(r, "anonymous_refused", st in (401, 403), "anonymous poll -> %d" % st)
    st, _, body, _ = ep.request("POST", "/v1/account/token", body=b'{"label":"conformance"}', headers={"Authorization": basic(user, password), "Content-Type": "application/json"})
    token = json.loads(body).get("token") if st == 200 else ""
    _check(r, "token_issued", bool(token), "POST /v1/account/token -> %d" % st)
    bearer = {"Authorization": "Bearer " + token}

    def subscribe(path, wanted, out, ready):
        try:
            gen = ep.stream_lines(path, headers=bearer, timeout=30)
            ready.set()
            for line in gen:
                text = line.decode().strip()
                if wanted in text:
                    out.append(text)
                    return
        except Exception as e:  # reported by the waiting check
            out.append("error: %s" % e)
        finally:
            ready.set()

    for kind, path in (("stream_json", "/%s/json" % topic), ("stream_sse", "/%s/sse" % topic)):
        marker = "%s-%s" % (kind, os.urandom(4).hex())
        got, ready = [], threading.Event()
        t = threading.Thread(target=subscribe, args=(path, marker, got, ready), daemon=True)
        t.start()
        ready.wait(10)
        time.sleep(0.5)
        st, _, _, _ = ep.request("POST", "/" + topic, body=marker.encode(), headers=bearer)
        t.join(15)
        _check(r, kind, st == 200 and got and marker in got[0], "publish -> %d, stream saw %s" % (st, (got[0][:80] if got else "nothing")))
    # WebSocket.
    marker = "ws-" + os.urandom(4).hex()
    try:
        ws = ep.websocket("/%s/ws" % topic, headers=bearer)
        first = ws.recv_text()  # the open event
        st, _, _, _ = ep.request("POST", "/" + topic, body=marker.encode(), headers=bearer)
        msg = ws.recv_text()
        ws.close()
        _check(r, "websocket", marker in msg, "open %s, then %s" % (json.loads(first).get("event"), msg[:80]))
    except Exception as e:
        _check(r, "websocket", False, str(e))
    # Attachments.
    blob = os.urandom(300 * 1024)
    st, _, body, _ = ep.request("PUT", "/" + topic, body=blob, headers={**bearer, "Filename": "blob.bin"}, timeout=60)
    att = json.loads(body).get("attachment", {}) if st == 200 else {}
    _check(r, "upload", st == 200 and att.get("size") == len(blob), "PUT attachment -> %d" % st)
    u = urllib.parse.urlsplit(att.get("url", ""))
    _check(r, "links_use_host_and_scheme", u.scheme == "https" and u.netloc == ep.authority, "attachment link %s" % att.get("url"))
    st, _, got, _ = ep.request("GET", path_of(att.get("url", "/")), headers=bearer, timeout=60)
    _check(r, "download", st == 200 and got == blob, "download -> %d" % st)
    st, _, body, _ = ep.request("GET", "/%s/json?poll=1" % topic, headers=bearer)
    _check(r, "api_poll", st == 200 and body.count(b"\n") >= 3, "poll -> %d, %d messages" % (st, body.count(b"\n")))
    return r
