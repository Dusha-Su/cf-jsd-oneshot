"""Default fingerprint loading + remapping for UA / origin."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from urllib.parse import urlparse

_FP_PATH = Path(__file__).resolve().parent / "data" / "fingerprint.json"


def load_default_fingerprint() -> dict:
    return json.loads(_FP_PATH.read_text(encoding="utf-8"))


def adapt_fingerprint(
    fingerprint: dict,
    *,
    page_url: str,
    user_agent: str,
) -> dict:
    """
    Remap a captured fingerprint so origin / domain / UA keys match the target.
    """
    fp = copy.deepcopy(fingerprint)
    parsed = urlparse(page_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    domain = parsed.netloc

    # Remap origin key (CF stores origin as a top-level key → ["origin"])
    for key in list(fp):
        if isinstance(fp.get(key), list) and fp[key] == ["origin"]:
            if key != origin:
                fp[origin] = fp.pop(key)
            break

    # Remap domain key → ["d.domain"]
    for key in list(fp):
        if isinstance(fp.get(key), list) and "d.domain" in fp[key]:
            if key != domain:
                fp[domain] = fp.pop(key)
            break

    # Remap d.baseURI
    for key in list(fp):
        vals = fp.get(key)
        if isinstance(vals, list) and "d.baseURI" in vals:
            if key != page_url:
                fp[page_url] = fp.pop(key)
            break

    # Remap n.userAgent / n.appVersion buckets
    app_version = user_agent.replace("Mozilla/", "", 1) if user_agent.startswith("Mozilla/") else user_agent
    for key in list(fp):
        vals = fp.get(key)
        if not isinstance(vals, list):
            continue
        if "n.userAgent" in vals and key != user_agent:
            fp[user_agent] = fp.pop(key)
        elif "n.appVersion" in vals and key != app_version:
            # may have already been popped if same string as UA in weird cases
            if key in fp:
                fp[app_version] = fp.pop(key)

    # Platform hint from UA
    if "Windows" in user_agent:
        platform = "Win32"
    elif "Android" in user_agent:
        platform = "Linux armv8l"
    elif "iPhone" in user_agent or "iPad" in user_agent:
        platform = "iPhone"
    else:
        platform = "MacIntel"
    for key in list(fp):
        vals = fp.get(key)
        if isinstance(vals, list) and "n.platform" in vals and key != platform:
            fp[platform] = fp.pop(key)
            break

    return fp


def sec_ch_ua_from_chrome_ua(user_agent: str) -> str:
    """Build a plausible sec-ch-ua from a Chrome UA string."""
    import re

    match = re.search(r"Chrome/(\d+)", user_agent)
    major = match.group(1) if match else "150"
    return (
        f'"Chromium";v="{major}", "Google Chrome";v="{major}", '
        f'"Not_A Brand";v="99"'
    )


def sec_ch_ua_platform(user_agent: str) -> str:
    if "Windows" in user_agent:
        return '"Windows"'
    if "Android" in user_agent:
        return '"Android"'
    return '"macOS"'
