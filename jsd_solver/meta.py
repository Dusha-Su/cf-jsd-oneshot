"""Parse Cloudflare JSD page HTML + main.js into oneshot metadata."""

from __future__ import annotations

import base64
import re
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urljoin, urlparse

_CV_RE = re.compile(r"r:'([^']+)'.*?t:'([^']+)'", re.DOTALL)
_SCRIPT_SRC_RE = re.compile(
    r"""src=['"](/cdn-cgi/challenge-platform/[^'"]*jsd[^'"]*)['"]""",
    re.IGNORECASE,
)
_PLATFORM_RE = re.compile(r"/cdn-cgi/challenge-platform/(h/[bg])/")
_ALPHABET_RE = re.compile(r"['\"`]([a-zA-Z0-9+\-$]{65})['\"`]")
_ONESHOT_PATTERNS = (
    re.compile(r"`(/jsd/oneshot/[^`]+)`"),
    re.compile(r"`(/jsd/r/[^`]+)`"),
    re.compile(r"['\"](/jsd/oneshot/[^'\"]+)['\"]"),
    re.compile(r"['\"](/jsd/r/[^'\"]+)['\"]"),
    re.compile(r"(/jsd/oneshot/[a-zA-Z0-9._:/\-]+/)"),
    re.compile(r"(/jsd/r/[a-zA-Z0-9._:/\-]+/)"),
)

DEFAULT_SCRIPT = "/cdn-cgi/challenge-platform/scripts/jsd/main.js"
MIN_MAIN_JS_LEN = 1000


@dataclass
class JSDMeta:
    origin: str
    platform: str
    alphabet: str
    oneshot_path: str
    ray_id: str
    t: int
    oneshot_url: str
    main_js_url: str = ""
    page_url: str = ""
    script_path: str = DEFAULT_SCRIPT

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def extract_cv_params(html: str) -> tuple[str, int] | None:
    match = _CV_RE.search(html or "")
    if not match:
        return None
    ray = match.group(1)
    t_value = int(base64.b64decode(match.group(2)).decode())
    return ray, t_value


def extract_script_path(html: str) -> str:
    match = _SCRIPT_SRC_RE.search(html or "")
    return match.group(1) if match else DEFAULT_SCRIPT


def extract_alphabet(js: str) -> str:
    for match in _ALPHABET_RE.finditer(js):
        value = match.group(1)
        if (
            re.search(r"[a-z]", value)
            and re.search(r"[A-Z]", value)
            and re.search(r"\d", value)
        ):
            return value
    raise ValueError("JSD compression alphabet not found in main.js")


def extract_oneshot_path(js: str) -> str:
    for pattern in _ONESHOT_PATTERNS:
        match = pattern.search(js)
        if not match:
            continue
        path = (match.group(1) if match.lastindex else match.group(0)).strip("'\"")
        if path.startswith("/jsd/"):
            if not path.endswith("/"):
                path += "/"
            return path
    raise ValueError("JSD oneshot path not found in main.js")


def extract_platform(js: str, final_url: str = "") -> str:
    for candidate in (final_url, js):
        if not candidate:
            continue
        match = _PLATFORM_RE.search(candidate)
        if match:
            return match.group(1)
    return "h/b"


def looks_like_main_js(js: str) -> bool:
    if len(js) < MIN_MAIN_JS_LEN:
        return False
    head = js[:500].lower()
    if "<html" in head or "<!doctype" in head:
        return False
    return "jsd" in js or "_cf" in js


def build_meta(
    *,
    page_url: str,
    html: str,
    js: str,
    main_js_url: str = "",
) -> JSDMeta:
    parsed = urlparse(page_url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("page_url must be absolute, e.g. https://example.com/")
    origin = f"{parsed.scheme}://{parsed.netloc}"

    cv = extract_cv_params(html)
    if not cv:
        raise ValueError(
            "page has no __CF$cv$params (r/t) — pick a URL that triggers JSD"
        )
    ray_id, t_value = cv

    if not looks_like_main_js(js):
        raise ValueError("main.js body does not look like Cloudflare JSD script")

    alphabet = extract_alphabet(js)
    oneshot_path = extract_oneshot_path(js)
    platform = extract_platform(js, main_js_url)
    script_path = extract_script_path(html)
    oneshot_url = (
        f"{origin}/cdn-cgi/challenge-platform/{platform}{oneshot_path}{ray_id}"
    )
    return JSDMeta(
        origin=origin,
        platform=platform,
        alphabet=alphabet,
        oneshot_path=oneshot_path,
        ray_id=ray_id,
        t=t_value,
        oneshot_url=oneshot_url,
        main_js_url=main_js_url or urljoin(origin, script_path),
        page_url=page_url,
        script_path=script_path,
    )
