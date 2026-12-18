"""A tiny HTTP API the Go agent ships logs to. Standard library only.

  POST /ingest   {"source": "auth.log", "lines": ["...", "..."]}
  GET  /alerts   recent alerts as JSON
  GET  /health   {"status": "ok", "events": N}

Every request must carry "Authorization: Bearer <token>".
"""

import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .pipeline import Pipeline

MAX_BODY = 5 * 1024 * 1024  # refuse anything over 5 MB


def make_handler(pipeline: Pipeline, token: str):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self) -> bool:
            got = self.headers.get("Authorization", "")
            # compare_digest avoids leaking the token through response timing
            return hmac.compare_digest(got.encode(), f"Bearer {token}".encode())

        def do_GET(self):
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            if self.path == "/health":
                return self._send(200, {"status": "ok", "events": pipeline.store.count_events()})
            if self.path == "/alerts":
                return self._send(200, {"alerts": pipeline.store.recent_alerts()})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            if self.path != "/ingest":
                return self._send(404, {"error": "not found"})
            length = int(self.headers.get("Content-Length", 0))
            if length <= 0 or length > MAX_BODY:
                return self._send(413, {"error": "body missing or too large"})
            try:
                body = json.loads(self.rfile.read(length))
                source, lines = body["source"], body["lines"]
                if not isinstance(lines, list):
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                return self._send(400, {"error": "expected {source, lines[]}"})
            parsed, alerts = pipeline.ingest([str(l) for l in lines], str(source))
            for a in alerts:
                print(f"[ALERT] {a.severity.upper():8} {a.rule_id} {a.host}: {a.summary}")
            self._send(200, {"received": len(lines), "parsed": parsed, "alerts": len(alerts)})

    return Handler


def serve(pipeline: Pipeline, host: str, port: int, token: str) -> None:
    httpd = ThreadingHTTPServer((host, port), make_handler(pipeline, token))
    print(f"LabSIEM engine listening on http://{host}:{port}")
    httpd.serve_forever()
