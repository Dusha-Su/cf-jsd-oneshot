"""
Tiny local HTTP API so Go / Rust / Node / anything can call the solver.

    python -m jsd_solver serve --port 8191

    POST /solve  {"url":"https://example.com/","proxy":"http://user:pass@host:port"}
"""

from __future__ import annotations

import json
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from .solver import CloudflareJSDSolver
from .updater import update_jsd


def _read_json(handler: BaseHTTPRequestHandler) -> dict[str, Any]:
    length = int(handler.headers.get("Content-Length") or 0)
    raw = handler.rfile.read(length) if length else b"{}"
    if not raw:
        return {}
    return json.loads(raw.decode("utf-8"))


def _send(handler: BaseHTTPRequestHandler, code: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Headers", "Content-Type")
    handler.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
    handler.end_headers()
    handler.wfile.write(body)


def make_handler(defaults: dict[str, Any]):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            print(f"[jsd-solver] {self.address_string()} {fmt % args}")

        def do_OPTIONS(self) -> None:  # noqa: N802
            _send(self, 204, {})

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/", "/health"):
                _send(self, 200, {"ok": True, "service": "jsd-solver"})
                return
            _send(self, 404, {"success": False, "error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                data = _read_json(self)
            except Exception as exc:
                _send(self, 400, {"success": False, "error": f"bad json: {exc}"})
                return

            try:
                if path in ("/solve", "/harvest"):
                    _send(self, 200, self._solve(data))
                elif path == "/encode":
                    _send(self, 200, self._encode(data))
                elif path == "/meta":
                    _send(self, 200, self._meta(data))
                elif path == "/update":
                    _send(self, 200, self._update(data))
                else:
                    _send(self, 404, {"success": False, "error": "not found"})
            except Exception as exc:
                _send(
                    self,
                    500,
                    {
                        "success": False,
                        "error": str(exc),
                        "trace": traceback.format_exc(),
                    },
                )

        def _solver(self, data: dict[str, Any]) -> CloudflareJSDSolver:
            return CloudflareJSDSolver(
                proxy=data.get("proxy") or defaults.get("proxy"),
                user_agent=data.get("user_agent") or defaults.get("user_agent"),
                fingerprint=data.get("fingerprint") or defaults.get("fingerprint"),
                backend=data.get("backend") or defaults.get("backend") or "auto",
                timeout=float(data.get("timeout") or defaults.get("timeout") or 30),
                tls_profile=data.get("tls_profile")
                or defaults.get("tls_profile")
                or "chrome_131",
            )

        def _solve(self, data: dict[str, Any]) -> dict[str, Any]:
            url = data.get("url")
            if not url:
                return {"success": False, "error": "url is required"}
            result = self._solver(data).solve(
                url, javascript_url=data.get("javascript_url")
            )
            return result.to_dict()

        def _encode(self, data: dict[str, Any]) -> dict[str, Any]:
            url = data.get("url")
            if not url:
                return {"success": False, "error": "url is required"}
            out = self._solver(data).encode_body(
                url, javascript_url=data.get("javascript_url")
            )
            return {"success": True, **out}

        def _meta(self, data: dict[str, Any]) -> dict[str, Any]:
            url = data.get("url")
            if not url:
                return {"success": False, "error": "url is required"}
            meta = self._solver(data).fetch_meta(
                url, javascript_url=data.get("javascript_url")
            )
            return {"success": True, "meta": meta}

        def _update(self, data: dict[str, Any]) -> dict[str, Any]:
            url = data.get("url")
            if not url:
                return {"success": False, "error": "url is required"}
            result = update_jsd(
                url,
                cache_dir=data.get("cache_dir"),
                proxy=data.get("proxy") or defaults.get("proxy"),
                user_agent=data.get("user_agent") or defaults.get("user_agent"),
                backend=data.get("backend") or defaults.get("backend") or "auto",
                timeout=float(data.get("timeout") or defaults.get("timeout") or 30),
                javascript_url=data.get("javascript_url"),
            )
            return {"success": True, **result.to_dict()}

    return Handler


def serve(
    host: str = "127.0.0.1",
    port: int = 8191,
    *,
    proxy: str | None = None,
    user_agent: str | None = None,
    backend: str = "auto",
) -> None:
    defaults: dict[str, Any] = {
        "proxy": proxy,
        "user_agent": user_agent,
        "backend": backend,
        "timeout": 30,
    }
    httpd = ThreadingHTTPServer((host, port), make_handler(defaults))
    print(f"jsd-solver listening on http://{host}:{port}")
    print("  POST /solve   {\"url\":\"https://example.com/\"}")
    print("  POST /encode  {\"url\":\"https://example.com/\"}")
    print("  POST /meta    {\"url\":\"https://example.com/\"}")
    print("  POST /update  {\"url\":\"https://example.com/\"}")
    print("  GET  /health")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down")
        httpd.server_close()
