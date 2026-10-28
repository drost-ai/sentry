"""A generic MCP stdio client (Python standard library only), written from
the protocol specification and independent of the bridge's Go SDK. It
starts an MCP server command, negotiates a protocol version, lists tools
and calls them; it knows nothing about Sentry."""

import json
import subprocess
import threading


class MCPError(Exception):
    pass


class StdioClient:
    PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18"]

    def __init__(self, command, timeout=30):
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        self.timeout = timeout
        self.next_id = 0
        self.lock = threading.Lock()
        self.server_info = None
        self.protocol_version = None

    def _send(self, msg):
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def request(self, method, params=None):
        with self.lock:
            self.next_id += 1
            rid = self.next_id
            self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    raise MCPError("server closed the connection: " + self.proc.stderr.read()[-500:])
                msg = json.loads(line)
                if msg.get("id") != rid:
                    continue  # notifications or other traffic
                if "error" in msg:
                    raise MCPError("%s: %s" % (method, msg["error"]))
                return msg["result"]

    def initialize(self):
        res = self.request("initialize", {"protocolVersion": self.PROTOCOL_VERSIONS[0], "capabilities": {},
                                          "clientInfo": {"name": "generic-mcp-conformance-client", "version": "1"}})
        if res.get("protocolVersion") not in self.PROTOCOL_VERSIONS:
            raise MCPError("unsupported protocol version %r" % res.get("protocolVersion"))
        self.protocol_version = res["protocolVersion"]
        self.server_info = res.get("serverInfo")
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return res

    def tools(self):
        out, cursor = [], None
        while True:
            res = self.request("tools/list", {"cursor": cursor} if cursor else {})
            out.extend(res.get("tools", []))
            cursor = res.get("nextCursor")
            if not cursor:
                return out

    def call(self, name, arguments=None):
        """Call a tool; returns (structured result, is_error)."""
        res = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        content = res.get("structuredContent")
        if content is None:
            texts = [c.get("text", "") for c in res.get("content", []) if c.get("type") == "text"]
            content = json.loads(texts[0]) if texts else None
        return content, bool(res.get("isError"))

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()
