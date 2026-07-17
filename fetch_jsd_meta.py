#!/usr/bin/env python3
"""
Fetch live Cloudflare JSD metadata and build / decode oneshot bodies.

What this script can do
-----------------------
1. Hit a URL that serves Cloudflare's invisible JSD challenge
2. Extract from the HTML:
     - ray id  (r)
     - token t (base64 → int) used inside the oneshot JSON
     - script path for main.js
3. Download main.js (follows 302 to the versioned h/b or h/g path)
4. Extract:
     - compression alphabet (65-char string)
     - oneshot path (/jsd/oneshot/...)
     - platform (h/b or h/g)
5. Optionally encode a ready-to-POST oneshot body
6. Optionally decode a captured oneshot body → recover fingerprint JSON

stdlib only (urllib). For real clearance cookies you still need browser-like
TLS + a matching navigator fingerprint — this tool gets you the crypto/meta.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import ssl
import sys
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

from cf_oneshot import decode_oneshot, encode_oneshot

HERE = Path(__file__).resolve().parent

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

DEFAULT_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
)
DEFAULT_SCRIPT = "/cdn-cgi/challenge-platform/scripts/jsd/main.js"


def _http_get(url: str, *, ua: str, referer: str = "", timeout: float = 30.0) -> tuple[int, str, str, dict[str, str]]:
    """
    GET url following redirects manually so we can see final URL / set-cookie.
    Returns (status, body_text, final_url, response_headers_lower).
    """
    headers = {
        "user-agent": ua,
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9",
    }
    if referer:
        headers["referer"] = referer

    ctx = ssl.create_default_context()
    current = url
    for _ in range(8):
        req = Request(current, headers=headers, method="GET")
        try:
            with urlopen(req, timeout=timeout, context=ctx) as resp:
                status = getattr(resp, "status", 200)
                final = resp.geturl() or current
                raw = resp.read()
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                text = raw.decode("utf-8", errors="replace")
                return status, text, final, hdrs
        except HTTPError as exc:
            # urllib may raise on 3xx depending on version; handle Location.
            if exc.code in (301, 302, 303, 307, 308):
                loc = exc.headers.get("Location") or ""
                if not loc:
                    raise
                current = urljoin(current, loc)
                continue
            body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            return exc.code, body, current, hdrs
    raise RuntimeError(f"too many redirects for {url}")


def extract_cv_params(html: str) -> tuple[str, int] | None:
    """Return (ray_id, t_int) from __CF$cv$params embedded in page HTML."""
    match = _CV_RE.search(html or "")
    if not match:
        return None
    ray = match.group(1)
    t_b64 = match.group(2)
    t_value = int(base64.b64decode(t_b64).decode())
    return ray, t_value


def extract_script_path(html: str) -> str:
    match = _SCRIPT_SRC_RE.search(html or "")
    if match:
        return match.group(1)
    return DEFAULT_SCRIPT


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


def fetch_jsd_meta(page_url: str, *, ua: str = DEFAULT_UA, timeout: float = 30.0) -> dict[str, Any]:
    """
    Full pipeline: page HTML → cv params → main.js → alphabet / oneshot / platform.
    """
    parsed = urlparse(page_url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("page_url must be absolute, e.g. https://example.com/")

    origin = f"{parsed.scheme}://{parsed.netloc}"
    status, html, final_page, _ = _http_get(page_url, ua=ua, timeout=timeout)
    if status >= 400 and "challenge-platform" not in html and "cf$" not in html.lower():
        raise RuntimeError(f"page GET failed HTTP {status}")

    cv = extract_cv_params(html)
    script_path = extract_script_path(html)
    script_url = urljoin(origin, script_path)

    # Follow redirects for main.js (CF often 302s to /h/b/scripts/jsd/<id>/main.js)
    status_js, js, final_js, _ = _http_get(
        script_url, ua=ua, referer=final_page or page_url, timeout=timeout
    )
    # Manual follow if we landed on a tiny redirect stub (some stacks)
    if status_js in (301, 302, 303, 307, 308) or (
        status_js == 200 and len(js) < 500 and "location" in js.lower()
    ):
        # try common redirect: Location already handled; if body is HTML challenge, fail clearly
        pass
    if status_js != 200 or len(js) < 1000:
        raise RuntimeError(
            f"main.js fetch failed HTTP {status_js} len={len(js)} url={final_js}"
        )

    alphabet = extract_alphabet(js)
    oneshot_path = extract_oneshot_path(js)
    platform = extract_platform(js, final_js)

    meta: dict[str, Any] = {
        "page_url": page_url,
        "final_page_url": final_page,
        "page_status": status,
        "origin": origin,
        "script_path": script_path,
        "main_js_url": final_js,
        "platform": platform,
        "alphabet": alphabet,
        "oneshot_path": oneshot_path,
        "has_cv_params": cv is not None,
    }
    if cv:
        ray, t_value = cv
        meta["ray_id"] = ray
        meta["t"] = t_value
        meta["oneshot_url"] = (
            f"{origin}/cdn-cgi/challenge-platform/{platform}"
            f"{oneshot_path}{ray}"
        )
    return meta


def build_oneshot_body(
    *,
    t: int,
    fingerprint: dict,
    alphabet: str,
    lhr: str = "about:blank",
) -> str:
    payload = {
        "t": t,
        "lhr": lhr,
        "api": False,
        "c": False,
        "payload": fingerprint,
    }
    return encode_oneshot(payload, alphabet)


def cmd_fetch(args: argparse.Namespace) -> int:
    meta = fetch_jsd_meta(args.url, ua=args.ua, timeout=args.timeout)
    out = Path(args.out) if args.out else None

    print("=== Cloudflare JSD metadata ===")
    for key in (
        "origin",
        "page_status",
        "platform",
        "alphabet",
        "oneshot_path",
        "main_js_url",
        "ray_id",
        "t",
        "oneshot_url",
    ):
        if key in meta:
            print(f"{key:14} {meta[key]}")

    if out:
        out.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote {out}")

    if args.encode:
        fp_path = Path(args.fingerprint)
        if not fp_path.exists():
            print(f"ERROR: fingerprint file not found: {fp_path}", file=sys.stderr)
            return 2
        if "t" not in meta:
            print(
                "ERROR: page had no __CF$cv$params (r/t). "
                "Cannot encode without t. Pass a page that triggers JSD.",
                file=sys.stderr,
            )
            return 2
        fingerprint = json.loads(fp_path.read_text(encoding="utf-8"))
        body = build_oneshot_body(
            t=int(meta["t"]),
            fingerprint=fingerprint,
            alphabet=meta["alphabet"],
        )
        body_path = Path(args.body_out or "oneshot_body.txt")
        body_path.write_text(body, encoding="utf-8")
        print(f"\nEncoded oneshot body → {body_path} ({len(body)} chars)")
        print("POST this as Content-Type: text/plain;charset=UTF-8 to:")
        print(f"  {meta['oneshot_url']}")
    return 0


def cmd_decode(args: argparse.Namespace) -> int:
    body = Path(args.body).read_text(encoding="utf-8").strip()
    alphabet = args.alphabet
    if args.meta:
        meta = json.loads(Path(args.meta).read_text(encoding="utf-8"))
        alphabet = alphabet or meta.get("alphabet")
    if not alphabet:
        print("ERROR: provide --alphabet or --meta meta.json", file=sys.stderr)
        return 2

    obj = decode_oneshot(body, alphabet)
    print("=== Decoded oneshot JSON ===")
    print(f"t          {obj.get('t')}")
    print(f"lhr        {obj.get('lhr')}")
    print(f"api        {obj.get('api')}")
    print(f"c          {obj.get('c')}")
    payload = obj.get("payload")
    print(f"payload    {type(payload).__name__}", end="")
    if isinstance(payload, dict):
        print(f" ({len(payload)} keys)")
    else:
        print()

    if args.fingerprint_out and isinstance(payload, dict):
        Path(args.fingerprint_out).write_text(
            json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8"
        )
        print(f"Wrote fingerprint → {args.fingerprint_out}")

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote full JSON → {args.json_out}")
    return 0


def cmd_encode(args: argparse.Namespace) -> int:
    alphabet = args.alphabet
    t = args.t
    if args.meta:
        meta = json.loads(Path(args.meta).read_text(encoding="utf-8"))
        alphabet = alphabet or meta.get("alphabet")
        if t is None and "t" in meta:
            t = int(meta["t"])
    if not alphabet or t is None:
        print("ERROR: need --alphabet and --t (or --meta with both)", file=sys.stderr)
        return 2

    fingerprint = json.loads(Path(args.fingerprint).read_text(encoding="utf-8"))
    body = build_oneshot_body(t=int(t), fingerprint=fingerprint, alphabet=alphabet)
    out = Path(args.out or "oneshot_body.txt")
    out.write_text(body, encoding="utf-8")
    print(f"Wrote {out} ({len(body)} chars)")
    if args.meta:
        meta = json.loads(Path(args.meta).read_text(encoding="utf-8"))
        if meta.get("oneshot_url"):
            print("POST to:", meta["oneshot_url"])
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="fetch_jsd_meta.py",
        description="Fetch Cloudflare JSD alphabet / oneshot path / cv params; encode or decode oneshot bodies.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  # 1) Pull live alphabet + oneshot path + ray/t from a site
  python fetch_jsd_meta.py fetch https://www.example.com/ --out meta.json

  # 2) Same, and encode an oneshot body using example_fingerprint.json
  python fetch_jsd_meta.py fetch https://www.example.com/ --out meta.json \\
      --encode --fingerprint example_fingerprint.json --body-out oneshot_body.txt

  # 3) Decode a captured oneshot POST body → save fingerprint
  python fetch_jsd_meta.py decode oneshot_body.txt --meta meta.json \\
      --fingerprint-out my_fingerprint.json

  # 4) Encode from saved meta + fingerprint
  python fetch_jsd_meta.py encode --meta meta.json \\
      --fingerprint my_fingerprint.json --out oneshot_body.txt
""".strip(),
    )
    p.add_argument("--ua", default=DEFAULT_UA, help="User-Agent for HTTP fetches")
    p.add_argument("--timeout", type=float, default=30.0)

    sub = p.add_subparsers(dest="cmd", required=True)

    fetch = sub.add_parser("fetch", help="Fetch page + main.js; print/save JSD metadata")
    fetch.add_argument("url", help="Page URL that loads Cloudflare JSD")
    fetch.add_argument("--out", help="Write metadata JSON here")
    fetch.add_argument("--encode", action="store_true", help="Also encode oneshot body")
    fetch.add_argument(
        "--fingerprint",
        default=str(HERE / "example_fingerprint.json"),
        help="Fingerprint JSON for --encode",
    )
    fetch.add_argument("--body-out", help="Where to write encoded oneshot body")
    fetch.set_defaults(func=cmd_fetch)

    dec = sub.add_parser("decode", help="Decode a captured oneshot body")
    dec.add_argument("body", help="File containing oneshot POST body text")
    dec.add_argument("--alphabet", help="65-char alphabet from main.js")
    dec.add_argument("--meta", help="meta.json from fetch (provides alphabet)")
    dec.add_argument("--fingerprint-out", help="Write payload fingerprint JSON here")
    dec.add_argument("--json-out", help="Write full decoded JSON here")
    dec.set_defaults(func=cmd_decode)

    enc = sub.add_parser("encode", help="Encode oneshot body from fingerprint + t")
    enc.add_argument("--meta", help="meta.json from fetch")
    enc.add_argument("--alphabet", help="65-char alphabet")
    enc.add_argument("--t", type=int, help="Challenge t integer")
    enc.add_argument(
        "--fingerprint",
        default=str(HERE / "example_fingerprint.json"),
        help="Navigator fingerprint JSON (payload)",
    )
    enc.add_argument("--out", help="Output oneshot body path")
    enc.set_defaults(func=cmd_encode)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (URLError, HTTPError, RuntimeError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
