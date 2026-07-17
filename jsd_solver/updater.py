"""
Extract live Cloudflare JSD main.js and auto-update local cache.

Writes:
  cache/<host>/main.js          — raw script
  cache/<host>/jsd_meta.json    — alphabet, oneshot_path, platform, urls
  cache/latest.json             — pointer to last successful update

Ray id / t are per page load (saved under last_challenge) but rotate every request;
alphabet + oneshot_path are what you care about for codec updates.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from .client import DEFAULT_UA, create_client
from .fingerprint import sec_ch_ua_from_chrome_ua, sec_ch_ua_platform
from .meta import (
    DEFAULT_SCRIPT,
    build_meta,
    extract_alphabet,
    extract_oneshot_path,
    extract_platform,
    extract_script_path,
    looks_like_main_js,
)
HERE = Path(__file__).resolve().parent
DEFAULT_CACHE_DIR = HERE.parent / "cache"
PACKAGE_CACHE = HERE / "data" / "jsd_cache.json"


@dataclass
class UpdateResult:
    changed: bool
    host: str
    meta_path: Path
    script_path: Path
    meta: dict[str, Any]
    previous: dict[str, Any] | None
    diff: list[str]
    info_diff: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "changed": self.changed,
            "host": self.host,
            "meta_path": str(self.meta_path),
            "script_path": str(self.script_path),
            "diff": self.diff,
            "info_diff": self.info_diff,
            "meta": self.meta,
        }


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _host_key(url: str) -> str:
    return urlparse(url).netloc.replace(":", "_")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


# Fields that break encode/decode if they rotate.
_CODEC_KEYS = ("alphabet", "oneshot_path", "platform")
# Informational — main.js body can differ per CDN edge without codec changes.
_INFO_KEYS = ("main_js_url", "script_sha256")


def _diff_meta(old: dict[str, Any] | None, new: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Return (codec_changes, info_changes)."""
    if not old:
        return ["initial fetch"], []
    codec: list[str] = []
    info: list[str] = []
    for key in _CODEC_KEYS:
        if old.get(key) != new.get(key):
            codec.append(key)
    for key in _INFO_KEYS:
        if old.get(key) != new.get(key):
            info.append(key)
    return codec, info


def fetch_script_bundle(
    url: str,
    *,
    proxy: str | None = None,
    user_agent: str = DEFAULT_UA,
    backend: str = "auto",
    timeout: float = 30.0,
    javascript_url: str | None = None,
) -> tuple[dict[str, Any], str, str]:
    """
    GET page + main.js.
    Returns (meta_dict, main_js_text, main_js_final_url).
    """
    client = create_client(
        user_agent=user_agent, proxy=proxy, timeout=timeout, backend=backend
    )
    sec_ch_ua = sec_ch_ua_from_chrome_ua(user_agent)
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    page = client.get(
        url,
        headers={
            "user-agent": user_agent,
            "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "accept-language": "en-US,en;q=0.9",
            "sec-ch-ua": sec_ch_ua,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": sec_ch_ua_platform(user_agent),
            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "upgrade-insecure-requests": "1",
        },
    )
    html = page.text or ""
    if not html:
        raise RuntimeError("page body is empty")

    script_path = extract_script_path(html)
    js_url = javascript_url or urljoin(origin, script_path or DEFAULT_SCRIPT)
    js_resp = client.get(
        js_url,
        headers={
            "user-agent": user_agent,
            "referer": page.url or url,
            "sec-ch-ua": sec_ch_ua,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": sec_ch_ua_platform(user_agent),
            "sec-fetch-dest": "script",
            "sec-fetch-mode": "no-cors",
            "sec-fetch-site": "same-origin",
        },
    )
    if js_resp.status_code != 200 or not looks_like_main_js(js_resp.text):
        raise RuntimeError(
            f"main.js fetch failed HTTP {js_resp.status_code} len={len(js_resp.text or '')}"
        )

    meta = build_meta(
        page_url=url,
        html=html,
        js=js_resp.text,
        main_js_url=js_resp.url,
    ).to_dict()
    return meta, js_resp.text, js_resp.url


def update_jsd(
    url: str,
    *,
    cache_dir: Path | str | None = None,
    proxy: str | None = None,
    user_agent: str = DEFAULT_UA,
    backend: str = "auto",
    timeout: float = 30.0,
    javascript_url: str | None = None,
    update_package_cache: bool = True,
    save_script: bool = True,
) -> UpdateResult:
    """
    Download main.js, extract fields, write cache. Returns whether anything rotated.
    """
    cache_root = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
    host = _host_key(url)
    host_dir = cache_root / host
    host_dir.mkdir(parents=True, exist_ok=True)

    meta_path = host_dir / "jsd_meta.json"
    script_path = host_dir / "main.js"
    previous = _load_json(meta_path)

    meta, js_text, js_final = fetch_script_bundle(
        url,
        proxy=proxy,
        user_agent=user_agent,
        backend=backend,
        timeout=timeout,
        javascript_url=javascript_url,
    )

    record: dict[str, Any] = {
        "updated_at": _utc_now(),
        "page_url": url,
        "host": host,
        "origin": meta["origin"],
        "platform": meta["platform"],
        "alphabet": meta["alphabet"],
        "oneshot_path": meta["oneshot_path"],
        "main_js_url": js_final or meta.get("main_js_url"),
        "script_path": meta.get("script_path"),
        "script_sha256": _sha256(js_text),
        "script_bytes": len(js_text.encode("utf-8")),
        "last_challenge": {
            "ray_id": meta.get("ray_id"),
            "t": meta.get("t"),
            "oneshot_url": meta.get("oneshot_url"),
        },
        # convenience extract also kept at top level for older tools
        "ray_id": meta.get("ray_id"),
        "t": meta.get("t"),
        "oneshot_url": meta.get("oneshot_url"),
    }

    codec_diff, info_diff = _diff_meta(previous, record)
    changed = previous is None or bool(codec_diff)

    if save_script:
        script_path.write_text(js_text, encoding="utf-8")

    meta_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")

    latest = {
        "updated_at": record["updated_at"],
        "host": host,
        "page_url": url,
        "meta_path": str(meta_path),
        "script_path": str(script_path) if save_script else None,
        "changed": changed,
        "diff": codec_diff,
        "info_diff": info_diff,
        "alphabet": record["alphabet"],
        "oneshot_path": record["oneshot_path"],
        "platform": record["platform"],
    }
    cache_root.mkdir(parents=True, exist_ok=True)
    (cache_root / "latest.json").write_text(
        json.dumps(latest, indent=2) + "\n", encoding="utf-8"
    )

    if update_package_cache:
        # Stable fields only — used as offline fallback by the library
        PACKAGE_CACHE.parent.mkdir(parents=True, exist_ok=True)
        PACKAGE_CACHE.write_text(
            json.dumps(
                {
                    "updated_at": record["updated_at"],
                    "source_url": url,
                    "host": host,
                    "platform": record["platform"],
                    "alphabet": record["alphabet"],
                    "oneshot_path": record["oneshot_path"],
                    "main_js_url": record["main_js_url"],
                    "script_sha256": record["script_sha256"],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    return UpdateResult(
        changed=changed,
        host=host,
        meta_path=meta_path,
        script_path=script_path,
        meta=record,
        previous=previous,
        diff=codec_diff,
        info_diff=info_diff,
    )


def watch_update(
    url: str,
    *,
    interval: float = 300.0,
    cache_dir: Path | str | None = None,
    proxy: str | None = None,
    user_agent: str = DEFAULT_UA,
    backend: str = "auto",
    timeout: float = 30.0,
    javascript_url: str | None = None,
    once: bool = False,
) -> None:
    """
    Poll the site and rewrite cache when alphabet / oneshot path / script changes.
    """
    print(f"[jsd-update] watching {url}")
    print(f"[jsd-update] interval={interval}s  cache={cache_dir or DEFAULT_CACHE_DIR}")
    while True:
        try:
            result = update_jsd(
                url,
                cache_dir=cache_dir,
                proxy=proxy,
                user_agent=user_agent,
                backend=backend,
                timeout=timeout,
                javascript_url=javascript_url,
            )
            stamp = result.meta.get("updated_at")
            if result.changed:
                print(
                    f"[jsd-update] {stamp} CHANGED ({', '.join(result.diff)}) "
                    f"alphabet={result.meta['alphabet'][:16]}… "
                    f"path={result.meta['oneshot_path']}"
                )
            else:
                extra = f" info={','.join(result.info_diff)}" if result.info_diff else ""
                print(
                    f"[jsd-update] {stamp} ok (codec stable) "
                    f"sha={result.meta['script_sha256'][:12]}…{extra}"
                )
        except Exception as exc:
            print(f"[jsd-update] ERROR: {exc}")

        if once:
            return
        time.sleep(max(5.0, float(interval)))


def load_cached_meta(
    host_or_url: str | None = None,
    *,
    cache_dir: Path | str | None = None,
) -> dict[str, Any] | None:
    """Load last extracted meta for a host (or package fallback)."""
    cache_root = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
    if host_or_url:
        host = _host_key(host_or_url) if "://" in host_or_url else host_or_url
        data = _load_json(cache_root / host / "jsd_meta.json")
        if data:
            return data
    latest = _load_json(cache_root / "latest.json")
    if latest and latest.get("meta_path"):
        data = _load_json(Path(latest["meta_path"]))
        if data:
            return data
    return _load_json(PACKAGE_CACHE)
