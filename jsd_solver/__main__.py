"""CLI entry: python -m jsd_solver ..."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .client import DEFAULT_UA
from .oneshot import decode_oneshot, encode_oneshot
from .server import serve
from .solver import CloudflareJSDSolver
from .updater import DEFAULT_CACHE_DIR, update_jsd, watch_update


def _load_json(path: str | None) -> dict | None:
    if not path:
        return None
    return json.loads(Path(path).read_text(encoding="utf-8"))


def cmd_solve(args: argparse.Namespace) -> int:
    solver = CloudflareJSDSolver(
        proxy=args.proxy,
        user_agent=args.ua,
        fingerprint=_load_json(args.fingerprint),
        backend=args.backend,
        timeout=args.timeout,
        tls_profile=args.tls_profile,
    )
    if args.json:
        result = solver.solve(args.url, javascript_url=args.javascript_url)
        print(json.dumps(result.to_dict(), indent=2))
        return 0 if result.success else 1

    try:
        clearance = solver.generate_cf_clearance(
            args.url, javascript_url=args.javascript_url
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(clearance)
    return 0


def cmd_encode(args: argparse.Namespace) -> int:
    solver = CloudflareJSDSolver(
        proxy=args.proxy,
        user_agent=args.ua,
        fingerprint=_load_json(args.fingerprint),
        backend=args.backend,
        timeout=args.timeout,
    )
    try:
        out = solver.encode_body(args.url, javascript_url=args.javascript_url)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if args.out:
        Path(args.out).write_text(out["body"], encoding="utf-8")
        print(f"wrote body → {args.out}")
        print("POST to:", out["oneshot_url"])
    else:
        print(json.dumps(out, indent=2)[:2000])
        if len(json.dumps(out)) > 2000:
            print("... (truncated; use --out)")
    return 0


def cmd_meta(args: argparse.Namespace) -> int:
    solver = CloudflareJSDSolver(
        proxy=args.proxy,
        user_agent=args.ua,
        backend=args.backend,
        timeout=args.timeout,
    )
    try:
        meta = solver.fetch_meta(args.url, javascript_url=args.javascript_url)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(meta, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    print(text)
    return 0


def cmd_decode(args: argparse.Namespace) -> int:
    body = Path(args.body).read_text(encoding="utf-8").strip()
    alphabet = args.alphabet
    if args.meta:
        meta = json.loads(Path(args.meta).read_text(encoding="utf-8"))
        alphabet = alphabet or meta.get("alphabet")
    if not alphabet:
        print("ERROR: need --alphabet or --meta", file=sys.stderr)
        return 2
    obj = decode_oneshot(body, alphabet)
    if args.fingerprint_out and isinstance(obj.get("payload"), dict):
        Path(args.fingerprint_out).write_text(
            json.dumps(obj["payload"], separators=(",", ":")) + "\n", encoding="utf-8"
        )
        print(f"wrote fingerprint → {args.fingerprint_out}")
    print(json.dumps({k: obj.get(k) for k in ("t", "lhr", "api", "c")}, indent=2))
    print("payload keys:", len(obj.get("payload") or {}))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    serve(
        host=args.host,
        port=args.port,
        proxy=args.proxy,
        user_agent=args.ua,
        backend=args.backend,
    )
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    if args.watch:
        try:
            watch_update(
                args.url,
                interval=args.interval,
                cache_dir=args.cache,
                proxy=args.proxy,
                user_agent=args.ua,
                backend=args.backend,
                timeout=args.timeout,
                javascript_url=args.javascript_url,
            )
        except KeyboardInterrupt:
            print("\nstopped")
        return 0

    try:
        result = update_jsd(
            args.url,
            cache_dir=args.cache,
            proxy=args.proxy,
            user_agent=args.ua,
            backend=args.backend,
            timeout=args.timeout,
            javascript_url=args.javascript_url,
            update_package_cache=not args.no_package_cache,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return 0

    print("=== JSD script extract / update ===")
    print(f"host           {result.host}")
    print(f"changed        {result.changed}  ({', '.join(result.diff) or 'none'})")
    if result.info_diff:
        print(f"info_diff      {', '.join(result.info_diff)}")
    print(f"platform       {result.meta['platform']}")
    print(f"alphabet       {result.meta['alphabet']}")
    print(f"oneshot_path   {result.meta['oneshot_path']}")
    print(f"main_js_url    {result.meta['main_js_url']}")
    print(f"script_sha256  {result.meta['script_sha256']}")
    print(f"wrote          {result.script_path}")
    print(f"wrote          {result.meta_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="jsd_solver",
        description="Cloudflare JSD oneshot solver (Python + HTTP API for any language)",
    )
    p.add_argument("--ua", default=DEFAULT_UA, help="User-Agent")
    p.add_argument("--proxy", default=None, help="http://user:pass@host:port")
    p.add_argument(
        "--backend",
        default="auto",
        choices=["auto", "tls_client", "curl_cffi", "urllib"],
    )
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--tls-profile", default="chrome_131")
    p.add_argument("--fingerprint", help="Path to fingerprint JSON")

    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("solve", help="Solve and print cf_clearance")
    s.add_argument("url")
    s.add_argument("--javascript-url", default=None)
    s.add_argument("--json", action="store_true", help="Print full JSON result")
    s.set_defaults(func=cmd_solve)

    e = sub.add_parser("encode", help="Fetch meta + encode oneshot body (no clearance needed)")
    e.add_argument("url")
    e.add_argument("--javascript-url", default=None)
    e.add_argument("--out", help="Write body text here")
    e.set_defaults(func=cmd_encode)

    m = sub.add_parser("meta", help="Fetch alphabet / oneshot path / ray / t")
    m.add_argument("url")
    m.add_argument("--javascript-url", default=None)
    m.add_argument("--out")
    m.set_defaults(func=cmd_meta)

    d = sub.add_parser("decode", help="Decode captured oneshot body → fingerprint")
    d.add_argument("body")
    d.add_argument("--alphabet")
    d.add_argument("--meta")
    d.add_argument("--fingerprint-out")
    d.set_defaults(func=cmd_decode)

    srv = sub.add_parser("serve", help="HTTP API for Go / Rust / Node / curl")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8191)
    srv.set_defaults(func=cmd_serve)

    u = sub.add_parser(
        "update",
        help="Download main.js, extract alphabet/path, auto-update cache",
    )
    u.add_argument("url")
    u.add_argument("--javascript-url", default=None)
    u.add_argument("--cache", default=str(DEFAULT_CACHE_DIR))
    u.add_argument(
        "--watch",
        action="store_true",
        help="Keep polling; rewrite cache when Cloudflare rotates",
    )
    u.add_argument(
        "--interval",
        type=float,
        default=300.0,
        help="Seconds between checks in --watch mode",
    )
    u.add_argument(
        "--no-package-cache",
        action="store_true",
        help="Skip updating jsd_solver/data/jsd_cache.json",
    )
    u.add_argument("--json", action="store_true")
    u.set_defaults(func=cmd_update)

    return p


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    main()
