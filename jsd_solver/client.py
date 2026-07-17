"""Pluggable HTTP clients (tls_client → curl_cffi → urllib)."""

from __future__ import annotations

import ssl
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.error import HTTPError
from urllib.parse import urljoin
from urllib.request import Request, urlopen

DEFAULT_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
)

# tls_client client_identifier that matches DEFAULT_UA roughly
DEFAULT_TLS_PROFILE = "chrome_131"


@dataclass
class HttpResponse:
    status_code: int
    text: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)


class HttpClient(Protocol):
    user_agent: str

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> HttpResponse: ...

    def post(
        self,
        url: str,
        *,
        data: str | bytes,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse: ...

    def cookie(self, name: str) -> str | None: ...

    def cookie_header(self) -> str: ...


def _norm_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not headers:
        return out
    for key, value in headers.items():
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            value = value[0] if value else ""
        out[str(key)] = str(value)
    return out


def _cookies_from_jar(jar: Any) -> dict[str, str]:
    if jar is None:
        return {}
    if isinstance(jar, dict):
        return {str(k): str(v) for k, v in jar.items()}
    try:
        return {c.name: c.value for c in jar}
    except Exception:
        pass
    try:
        return dict(jar.get_dict())  # type: ignore[attr-defined]
    except Exception:
        return {}


class TlsClientSession:
    """bogdanfinn tls-client (same family as the Node.js solver)."""

    def __init__(
        self,
        *,
        user_agent: str = DEFAULT_UA,
        proxy: str | None = None,
        client_identifier: str = DEFAULT_TLS_PROFILE,
        timeout: float = 30.0,
    ) -> None:
        import tls_client

        self.user_agent = user_agent
        self._proxy = proxy
        self._timeout = timeout
        self._session = tls_client.Session(
            client_identifier=client_identifier,
            random_tls_extension_order=True,
        )
        if proxy:
            self._session.proxies = {"http": proxy, "https": proxy}

    def _opts(self) -> dict[str, Any]:
        return {"timeout_seconds": int(self._timeout)}

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> HttpResponse:
        resp = self._session.get(url, headers=headers or {}, allow_redirects=True, **self._opts())
        return self._wrap(resp, url)

    def post(
        self,
        url: str,
        *,
        data: str | bytes,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        resp = self._session.post(
            url, data=data, headers=headers or {}, allow_redirects=True, **self._opts()
        )
        return self._wrap(resp, url)

    def cookie(self, name: str) -> str | None:
        try:
            value = self._session.cookies.get(name)
            return str(value) if value else None
        except Exception:
            jar = _cookies_from_jar(self._session.cookies)
            return jar.get(name)

    def cookie_header(self) -> str:
        jar = _cookies_from_jar(self._session.cookies)
        return "; ".join(f"{k}={v}" for k, v in jar.items())

    def _wrap(self, resp: Any, fallback_url: str) -> HttpResponse:
        text = getattr(resp, "text", None) or ""
        if not text and getattr(resp, "content", None):
            text = resp.content.decode("utf-8", errors="replace")
        headers = _norm_headers(getattr(resp, "headers", None))
        cookies = _cookies_from_jar(getattr(resp, "cookies", None))
        # merge session cookies
        cookies.update(_cookies_from_jar(self._session.cookies))
        return HttpResponse(
            status_code=int(getattr(resp, "status_code", 0) or 0),
            text=text,
            url=str(getattr(resp, "url", None) or fallback_url),
            headers=headers,
            cookies=cookies,
        )


class CurlCffiSession:
    """curl_cffi Chrome impersonation fallback."""

    def __init__(
        self,
        *,
        user_agent: str = DEFAULT_UA,
        proxy: str | None = None,
        impersonate: str = "chrome131",
        timeout: float = 30.0,
    ) -> None:
        from curl_cffi import requests as curl_requests

        self.user_agent = user_agent
        self._proxy = proxy
        self._timeout = timeout
        self._impersonate = impersonate
        self._session = curl_requests.Session()
        self._cookies: dict[str, str] = {}

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> HttpResponse:
        resp = self._session.get(
            url,
            headers=headers or {},
            proxy=self._proxy,
            timeout=self._timeout,
            impersonate=self._impersonate,
            allow_redirects=True,
        )
        return self._wrap(resp, url)

    def post(
        self,
        url: str,
        *,
        data: str | bytes,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        resp = self._session.post(
            url,
            data=data,
            headers=headers or {},
            proxy=self._proxy,
            timeout=self._timeout,
            impersonate=self._impersonate,
            allow_redirects=True,
        )
        return self._wrap(resp, url)

    def cookie(self, name: str) -> str | None:
        return self._cookies.get(name)

    def cookie_header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self._cookies.items())

    def _wrap(self, resp: Any, fallback_url: str) -> HttpResponse:
        cookies = _cookies_from_jar(getattr(resp, "cookies", None))
        self._cookies.update(cookies)
        try:
            self._cookies.update(_cookies_from_jar(self._session.cookies))
        except Exception:
            pass
        return HttpResponse(
            status_code=int(getattr(resp, "status_code", 0) or 0),
            text=resp.text or "",
            url=str(getattr(resp, "url", None) or fallback_url),
            headers=_norm_headers(getattr(resp, "headers", None)),
            cookies=dict(self._cookies),
        )


class UrllibSession:
    """stdlib-only client — fine for meta/encode; weak for real clearance."""

    def __init__(
        self,
        *,
        user_agent: str = DEFAULT_UA,
        proxy: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.user_agent = user_agent
        self._timeout = timeout
        self._cookies: dict[str, str] = {}
        if proxy:
            # urllib proxy via opener is awkward; document that tls_client is preferred
            self._proxy = proxy
        else:
            self._proxy = None
        self._ctx = ssl.create_default_context()

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> HttpResponse:
        return self._request("GET", url, headers=headers)

    def post(
        self,
        url: str,
        *,
        data: str | bytes,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        body = data.encode("utf-8") if isinstance(data, str) else data
        return self._request("POST", url, headers=headers, data=body)

    def cookie(self, name: str) -> str | None:
        return self._cookies.get(name)

    def cookie_header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self._cookies.items())

    def _request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
    ) -> HttpResponse:
        hdrs = {
            "user-agent": self.user_agent,
            "accept": "*/*",
            "accept-language": "en-US,en;q=0.9",
        }
        if self._cookies:
            hdrs["cookie"] = self.cookie_header()
        hdrs.update(headers or {})

        current = url
        for _ in range(8):
            req = Request(current, data=data if method != "GET" else None, headers=hdrs, method=method)
            try:
                with urlopen(req, timeout=self._timeout, context=self._ctx) as resp:
                    status = getattr(resp, "status", 200)
                    final = resp.geturl() or current
                    raw = resp.read()
                    self._ingest_set_cookie(resp.headers)
                    return HttpResponse(
                        status_code=status,
                        text=raw.decode("utf-8", errors="replace"),
                        url=final,
                        headers={k.lower(): v for k, v in resp.headers.items()},
                        cookies=dict(self._cookies),
                    )
            except HTTPError as exc:
                if exc.code in (301, 302, 303, 307, 308):
                    loc = exc.headers.get("Location") or ""
                    if not loc:
                        raise
                    self._ingest_set_cookie(exc.headers)
                    current = urljoin(current, loc)
                    data = None
                    method = "GET"
                    continue
                body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
                self._ingest_set_cookie(exc.headers)
                return HttpResponse(
                    status_code=exc.code,
                    text=body,
                    url=current,
                    headers={k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])},
                    cookies=dict(self._cookies),
                )
        raise RuntimeError(f"too many redirects for {url}")

    def _ingest_set_cookie(self, headers: Any) -> None:
        if not headers:
            return
        raw_list: list[str] = []
        try:
            raw_list = headers.get_all("Set-Cookie") or []  # type: ignore[attr-defined]
        except Exception:
            one = headers.get("Set-Cookie") or headers.get("set-cookie")
            if one:
                raw_list = [one]
        for item in raw_list:
            part = item.split(";", 1)[0]
            if "=" in part:
                name, value = part.split("=", 1)
                self._cookies[name.strip()] = value.strip()


def create_client(
    *,
    user_agent: str = DEFAULT_UA,
    proxy: str | None = None,
    timeout: float = 30.0,
    backend: str = "auto",
    tls_profile: str = DEFAULT_TLS_PROFILE,
) -> HttpClient:
    """
    backend: auto | tls_client | curl_cffi | urllib
    """
    backend = (backend or "auto").lower()
    errors: list[str] = []

    order: list[str]
    if backend == "auto":
        order = ["tls_client", "curl_cffi", "urllib"]
    else:
        order = [backend]

    for name in order:
        try:
            if name == "tls_client":
                return TlsClientSession(
                    user_agent=user_agent,
                    proxy=proxy,
                    client_identifier=tls_profile,
                    timeout=timeout,
                )
            if name == "curl_cffi":
                return CurlCffiSession(
                    user_agent=user_agent, proxy=proxy, timeout=timeout
                )
            if name == "urllib":
                return UrllibSession(
                    user_agent=user_agent, proxy=proxy, timeout=timeout
                )
        except Exception as exc:  # ImportError or init failure
            errors.append(f"{name}: {exc}")
            continue
    raise RuntimeError("no HTTP backend available: " + "; ".join(errors))
