"""Minimal HTTP client for the Sentry v1 API (standard library only)."""

import json
import os
import stat
import urllib.error
import urllib.parse
import urllib.request


class APIError(Exception):
    """A non-2xx response with the platform's structured error envelope."""

    def __init__(self, status, code, message, body):
        super().__init__(f"{status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message
        self.body = body


def read_token(path):
    """Read a token from an owner-only file, refusing group/other access."""
    mode = os.stat(path).st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise PermissionError(f"token file {path} must be owner-only (chmod 600)")
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


class SentryClient:
    """Calls the platform API as one principal."""

    def __init__(self, base_url, token, timeout=60):
        self.base = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        # Never route platform calls through environment proxies.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, method, path, body=None, query=None, raw=False):
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        data = None
        headers = {"Authorization": "Bearer " + self.token}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                payload = resp.read()
                if raw:
                    return payload, dict(resp.headers)
                return json.loads(payload) if payload else None
        except urllib.error.HTTPError as err:
            payload = err.read()
            try:
                detail = json.loads(payload)["error"]
            except (ValueError, KeyError, TypeError):
                detail = {"code": "non_json_error", "message": payload[:200].decode("utf-8", "replace")}
            raise APIError(err.code, detail.get("code"), detail.get("message"), detail) from None

    # Discovery and identity.
    def capabilities(self):
        return self.request("GET", "/v1/capabilities")

    def whoami(self):
        return self.request("GET", "/v1/whoami")

    def health(self):
        return self.request("GET", "/v1/health")

    # Evidence plane.
    def query_observations(self, target, **filters):
        body = {"target": target}
        body.update({k: v for k, v in filters.items() if v is not None})
        return self.request("POST", "/v1/observations/query", body)

    def iter_observations(self, target, limit=100, **filters):
        after = None
        while True:
            page = self.query_observations(target, limit=limit, after=after, **filters)
            yield from page["observations"]
            after = page.get("next")
            if not after or not page["observations"]:
                return

    def observation(self, evidence_id):
        return self.request("GET", "/v1/observations/" + evidence_id)

    def features(self, target, evidence_ids):
        return self.request("POST", "/v1/request-features/query", {"target": target, "evidence_ids": list(evidence_ids)})["features"]

    def raw_access(self, evidence_id, reason):
        return self.request("POST", f"/v1/evidence/{evidence_id}/access", {"reason": reason})

    def raw_body(self, path):
        return self.request("GET", path, raw=True)

    # Sensor evidence (E05): projections without source bytes, coverage and
    # audited raw records.
    def query_sensor(self, target, **filters):
        body = {"target": target}
        body.update({k: v for k, v in filters.items() if v is not None})
        return self.request("POST", "/v1/sensor/observations/query", body)

    def iter_sensor(self, target, limit=100, **filters):
        after = None
        while True:
            page = self.query_sensor(target, limit=limit, after=after, **filters)
            yield from page["observations"]
            after = page.get("next")
            if not after:
                return

    def sensor_observation(self, evidence_id):
        return self.request("GET", "/v1/sensor/observations/" + evidence_id)

    def sensor_coverage(self, target):
        return self.request("GET", "/v1/sensor/coverage", query={"target": target})

    def sensor_raw_access(self, evidence_id, reason):
        return self.request("POST", f"/v1/sensor/evidence/{evidence_id}/access", {"reason": reason})

    def events(self, cursor="", limit=None, wait=None, types=None, target=None):
        query = {"cursor": cursor, "limit": limit, "wait": wait, "target": target}
        if types:
            query["types"] = ",".join(types)
        return self.request("GET", "/v1/events", query=query)

    def incidents(self, target, limit=None):
        return self.request("GET", "/v1/incidents", query={"target": target, "limit": limit})["incidents"]

    def incident(self, incident_id):
        return self.request("GET", "/v1/incidents/" + incident_id)

    def incident_revision(self, incident_id, revision):
        return self.request("GET", f"/v1/incidents/{incident_id}/revisions/{revision}")

    def submit_assessment(self, assessment):
        return self.request("POST", "/v1/assessments", assessment)

    def grants(self):
        return self.request("GET", "/v1/grants")["grants"]

    # Actions.
    def preview(self, preview_request):
        return self.request("POST", "/v1/actions/preview", preview_request)

    def create_action(self, action_request):
        return self.request("POST", "/v1/actions", action_request)

    def action(self, action_id):
        return self.request("GET", "/v1/actions/" + action_id)

    def action_events(self, action_id):
        return self.request("GET", f"/v1/actions/{action_id}/events")["events"]

    def actions(self, target, state=None):
        return self.request("GET", "/v1/actions", query={"target": target, "state": state})["actions"]

    def revoke_action(self, action_id, reason):
        return self.request("POST", f"/v1/actions/{action_id}/revoke", {"reason": reason})

    def verify_action(self, action_id):
        return self.request("POST", f"/v1/actions/{action_id}/verify")
