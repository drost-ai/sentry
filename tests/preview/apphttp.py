"""Minimal HTTPS client for the preview conformance driver (Python
standard library only). It connects to an explicit address (the front
door) while sending SNI and Host for the application's name, so the
qualification never depends on DNS or the host's default route."""

import base64
import http.client
import json
import os
import socket
import ssl
import struct
import urllib.parse


class Endpoint:
    """An application reached by name through a front door address."""

    def __init__(self, hostname, port, connect_host, connect_port, ca_file, client_cert=None):
        self.hostname = hostname
        self.port = port
        self.connect = (connect_host, connect_port)
        self.ctx = ssl.create_default_context(cafile=ca_file)
        self.ctx.set_alpn_protocols(["http/1.1"])
        if client_cert:
            self.ctx.load_cert_chain(*client_cert)

    @property
    def authority(self):
        return self.hostname if self.port == 443 else "%s:%d" % (self.hostname, self.port)

    def base_url(self):
        return "https://" + self.authority

    def _socket(self, timeout):
        raw = socket.create_connection(self.connect, timeout=timeout)
        return self.ctx.wrap_socket(raw, server_hostname=self.hostname)

    def connection(self, timeout=15):
        ep = self

        class Conn(http.client.HTTPSConnection):
            def connect(self):
                self.sock = ep._socket(timeout)

        return Conn(self.hostname, self.port, timeout=timeout)

    def request(self, method, path, body=None, headers=None, timeout=15):
        headers = dict(headers or {})
        headers.setdefault("Host", self.authority)
        c = self.connection(timeout)
        try:
            c.request(method, path, body=body, headers=headers)
            r = c.getresponse()
            data = r.read()
            return r.status, dict((k.lower(), v) for k, v in r.getheaders()), data, r.msg.get_all("Set-Cookie") or []
        finally:
            c.close()

    def stream_lines(self, path, headers=None, timeout=20):
        """Open a long-lived GET and yield response lines as they arrive."""
        headers = dict(headers or {})
        headers.setdefault("Host", self.authority)
        c = self.connection(timeout)
        c.request("GET", path, headers=headers)
        r = c.getresponse()
        if r.status != 200:
            raise RuntimeError("stream %s answered %d" % (path, r.status))
        try:
            while True:
                line = r.fp.readline()
                if not line:
                    return
                yield line
        finally:
            c.close()

    def websocket(self, path, headers=None, timeout=20):
        """Open a WebSocket (HTTP/1.1 Upgrade) and return a reader of text frames."""
        s = self._socket(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        lines = ["GET %s HTTP/1.1" % path, "Host: " + self.authority, "Upgrade: websocket", "Connection: Upgrade",
                 "Sec-WebSocket-Key: " + key, "Sec-WebSocket-Version: 13"]
        for k, v in (headers or {}).items():
            lines.append("%s: %s" % (k, v))
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        f = s.makefile("rb")
        status = f.readline()
        if b" 101 " not in status:
            raise RuntimeError("websocket upgrade answered %r" % status)
        while f.readline() not in (b"\r\n", b""):
            pass
        return WebSocket(s, f)


class WebSocket:
    def __init__(self, sock, f):
        self.sock, self.f = sock, f

    def recv_text(self):
        while True:
            b1, b2 = self.f.read(2)
            op, n = b1 & 0x0F, b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self.f.read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self.f.read(8))[0]
            payload = self.f.read(n)
            if op == 0x1:
                return payload.decode()
            if op == 0x8:
                raise RuntimeError("websocket closed")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def basic(user, password):
    return "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode()).decode()


def multipart(field, filename, data):
    boundary = "b" + os.urandom(8).hex()
    body = ("--%s\r\nContent-Disposition: form-data; name=\"%s\"; filename=\"%s\"\r\nContent-Type: application/octet-stream\r\n\r\n" % (boundary, field, filename)).encode() + data + ("\r\n--%s--\r\n" % boundary).encode()
    return body, "multipart/form-data; boundary=" + boundary


def cookies(set_cookie_values, jar=None):
    """Merge Set-Cookie header values (one per header) into jar."""
    jar = dict(jar or {})
    for v in set_cookie_values:
        kv = v.split(";", 1)[0]
        if "=" in kv:
            k, val = kv.split("=", 1)
            jar[k.strip()] = val.strip()
    return jar


def cookie_header(jar):
    return "; ".join("%s=%s" % kv for kv in sorted(jar.items()))


def path_of(url):
    u = urllib.parse.urlsplit(url)
    return u.path + ("?" + u.query if u.query else "")


def jdump(v):
    return json.dumps(v, sort_keys=True)
