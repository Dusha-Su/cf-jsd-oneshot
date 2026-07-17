"""
Easy Cloudflare JSD oneshot solver (Python port of jsd-solver-nodejs style API).

    from jsd_solver import CloudflareJSDSolver
    clearance = CloudflareJSDSolver().generate_cf_clearance("https://example.com/")
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse

from .client import DEFAULT_UA, HttpClient, create_client
from .fingerprint import (
    adapt_fingerprint,
    load_default_fingerprint,
    sec_ch_ua_from_chrome_ua,
    sec_ch_ua_platform,
)
from .meta import DEFAULT_SCRIPT, build_meta, extract_script_path
from .oneshot import encode_oneshot


@dataclass
class SolveResult:
    success: bool
    cf_clearance: str | None = None
    cookies: dict[str, str] = field(default_factory=dict)
    cookie_header: str = ""
    user_agent: str = ""
    oneshot_url: str = ""
    status_code: int = 0
    meta: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "cf_clearance": self.cf_clearance,
            "cookies": self.cookies,
            "cookie_header": self.cookie_header,
            "user_agent": self.user_agent,
            "oneshot_url": self.oneshot_url,
            "status_code": self.status_code,
            "meta": self.meta,
            "error": self.error,
        }


class CloudflareJSDSolver:
    """
    Drop-in style solver:

        solver = CloudflareJSDSolver()
        cf_clearance = solver.generate_cf_clearance("https://example.com/path")
    """

    def __init__(
        self,
        client: HttpClient | None = None,
        *,
        fingerprint: dict | None = None,
        user_agent: str = DEFAULT_UA,
        proxy: str | None = None,
        timeout: float = 30.0,
        backend: str = "auto",
        tls_profile: str = "chrome_131",
        sec_ch_ua: str | None = None,
        adapt_fp: bool = True,
    ) -> None:
        self.user_agent = user_agent
        self.proxy = proxy
        self.timeout = timeout
        self.backend = backend
        self.tls_profile = tls_profile
        self.fingerprint = fingerprint or load_default_fingerprint()
        self.adapt_fp = adapt_fp
        self.sec_ch_ua = sec_ch_ua or sec_ch_ua_from_chrome_ua(user_agent)
        self._client = client

    @property
    def client(self) -> HttpClient:
        if self._client is None:
            self._client = create_client(
                user_agent=self.user_agent,
                proxy=self.proxy,
                timeout=self.timeout,
                backend=self.backend,
                tls_profile=self.tls_profile,
            )
        return self._client

    def generate_cf_clearance(
        self,
        url: str,
        javascript_url: str | None = None,
    ) -> str:
        """
        Solve JSD oneshot and return the cf_clearance cookie value.
        Raises RuntimeError on failure (matches Node.js throw style).
        """
        result = self.solve(url, javascript_url=javascript_url)
        if not result.success or not result.cf_clearance:
            raise RuntimeError(result.error or "response does not contain cf_clearance")
        return result.cf_clearance

    def solve(
        self,
        url: str,
        *,
        javascript_url: str | None = None,
    ) -> SolveResult:
        """Full solve — returns structured result (better for HTTP API / Go / Rust)."""
        try:
            return self._solve(url, javascript_url=javascript_url)
        except Exception as exc:
            return SolveResult(
                success=False,
                user_agent=self.user_agent,
                error=str(exc),
            )

    def _solve(
        self,
        url: str,
        *,
        javascript_url: str | None = None,
    ) -> SolveResult:
        parsed = urlparse(url)
        if not parsed.scheme or not parsed.netloc:
            raise ValueError("url must be absolute, e.g. https://example.com/")
        origin = f"{parsed.scheme}://{parsed.netloc}"
        client = self.client

        nav_headers = self._nav_headers()
        page = client.get(url, headers=nav_headers)
        html = page.text or ""
        if not html:
            raise RuntimeError("page body is empty")

        script_path = extract_script_path(html)
        js_url = javascript_url or urljoin(origin, script_path or DEFAULT_SCRIPT)
        js_resp = client.get(
            js_url,
            headers={
                "user-agent": self.user_agent,
                "referer": page.url or url,
                "sec-ch-ua": self.sec_ch_ua,
                "sec-ch-ua-mobile": "?0",
                "sec-ch-ua-platform": sec_ch_ua_platform(self.user_agent),
                "sec-fetch-dest": "script",
                "sec-fetch-mode": "no-cors",
                "sec-fetch-site": "same-origin",
            },
        )
        if js_resp.status_code != 200:
            raise RuntimeError(f"main.js HTTP {js_resp.status_code}")

        meta = build_meta(
            page_url=url,
            html=html,
            js=js_resp.text,
            main_js_url=js_resp.url,
        )

        fp = self.fingerprint
        if self.adapt_fp:
            fp = adapt_fingerprint(
                fp, page_url=url, user_agent=self.user_agent
            )

        body_obj = {
            "t": meta.t,
            "lhr": "about:blank",
            "api": False,
            "c": False,
            "payload": fp,
        }
        encoded = encode_oneshot(body_obj, meta.alphabet)

        post_headers = {
            "user-agent": self.user_agent,
            "content-type": "text/plain;charset=UTF-8",
            "origin": origin,
            "referer": page.url or url,
            "sec-ch-ua": self.sec_ch_ua,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": sec_ch_ua_platform(self.user_agent),
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-origin",
        }
        oneshot = client.post(meta.oneshot_url, data=encoded, headers=post_headers)

        clearance = client.cookie("cf_clearance") or oneshot.cookies.get("cf_clearance")
        cookies = dict(oneshot.cookies)
        # prefer live jar
        header = client.cookie_header()
        if header:
            for part in header.split(";"):
                part = part.strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    cookies[k] = v
            clearance = clearance or cookies.get("cf_clearance")

        return SolveResult(
            success=bool(clearance),
            cf_clearance=clearance,
            cookies=cookies,
            cookie_header=header or "; ".join(f"{k}={v}" for k, v in cookies.items()),
            user_agent=self.user_agent,
            oneshot_url=meta.oneshot_url,
            status_code=oneshot.status_code,
            meta=meta.to_dict(),
            error=None if clearance else "response does not contain cf_clearance",
        )

    def encode_body(self, url: str, *, javascript_url: str | None = None) -> dict[str, Any]:
        """
        Fetch meta + encode oneshot body without requiring clearance success.
        Useful when you POST with your own Go/Rust TLS client.
        """
        result_meta = self.fetch_meta(url, javascript_url=javascript_url)
        fp = self.fingerprint
        if self.adapt_fp:
            fp = adapt_fingerprint(fp, page_url=url, user_agent=self.user_agent)
        body_obj = {
            "t": result_meta["t"],
            "lhr": "about:blank",
            "api": False,
            "c": False,
            "payload": fp,
        }
        encoded = encode_oneshot(body_obj, result_meta["alphabet"])
        return {
            "body": encoded,
            "oneshot_url": result_meta["oneshot_url"],
            "user_agent": self.user_agent,
            "meta": result_meta,
            "headers": {
                "content-type": "text/plain;charset=UTF-8",
                "origin": result_meta["origin"],
                "referer": url,
                "user-agent": self.user_agent,
            },
        }

    def fetch_meta(self, url: str, javascript_url: str | None = None) -> dict[str, Any]:
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        client = self.client
        page = client.get(url, headers=self._nav_headers())
        script_path = extract_script_path(page.text or "")
        js_url = javascript_url or urljoin(origin, script_path or DEFAULT_SCRIPT)
        js_resp = client.get(
            js_url,
            headers={
                "user-agent": self.user_agent,
                "referer": page.url or url,
            },
        )
        meta = build_meta(
            page_url=url,
            html=page.text or "",
            js=js_resp.text,
            main_js_url=js_resp.url,
        )
        return meta.to_dict()

    def _nav_headers(self) -> dict[str, str]:
        return {
            "user-agent": self.user_agent,
            "accept": (
                "text/html,application/xhtml+xml,application/xml;q=0.9,"
                "image/avif,image/webp,image/apng,*/*;q=0.8"
            ),
            "accept-language": "en-US,en;q=0.9",
            "cache-control": "max-age=0",
            "sec-ch-ua": self.sec_ch_ua,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": sec_ch_ua_platform(self.user_agent),
            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-user": "?1",
            "upgrade-insecure-requests": "1",
        }


def generate_cf_clearance(
    url: str,
    *,
    proxy: str | None = None,
    user_agent: str = DEFAULT_UA,
    fingerprint: dict | None = None,
    backend: str = "auto",
) -> str:
    """One-liner helper."""
    return CloudflareJSDSolver(
        proxy=proxy,
        user_agent=user_agent,
        fingerprint=fingerprint,
        backend=backend,
    ).generate_cf_clearance(url)
