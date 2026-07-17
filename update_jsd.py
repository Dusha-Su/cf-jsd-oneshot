#!/usr/bin/env python3
"""
Extract Cloudflare JSD main.js and auto-update local cache.

Examples:
  # one-shot extract + write cache/
  python update_jsd.py https://www.coinspot.com.au/register

  # keep watching (re-check every 5 min)
  python update_jsd.py https://www.coinspot.com.au/register --watch --interval 300

  # custom cache dir + proxy
  python update_jsd.py https://example.com/ --cache ./my_cache --proxy http://user:pass@host:port
"""

from __future__ import annotations

import argparse
import json
import sys

from jsd_solver.client import DEFAULT_UA
from jsd_solver.updater import DEFAULT_CACHE_DIR, update_jsd, watch_update


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Download Cloudflare JSD main.js, extract alphabet/path, auto-update cache",
    )
    p.add_argument("url", help="Page URL that loads Cloudflare JSD")
    p.add_argument(
        "--cache",
        default=str(DEFAULT_CACHE_DIR),
        help=f"Cache directory (default: {DEFAULT_CACHE_DIR})",
    )
    p.add_argument("--proxy", default=None)
    p.add_argument("--ua", default=DEFAULT_UA)
    p.add_argument(
        "--backend",
        default="auto",
        choices=["auto", "tls_client", "curl_cffi", "urllib"],
    )
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--javascript-url", default=None, help="Override main.js URL")
    p.add_argument(
        "--watch",
        action="store_true",
        help="Keep polling and rewrite cache when CF rotates",
    )
    p.add_argument(
        "--interval",
        type=float,
        default=300.0,
        help="Seconds between checks in --watch mode (default 300)",
    )
    p.add_argument(
        "--no-package-cache",
        action="store_true",
        help="Do not update jsd_solver/data/jsd_cache.json",
    )
    p.add_argument("--json", action="store_true", help="Print result as JSON")
    args = p.parse_args(argv)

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
    print(f"script         {result.script_path}")
    print(f"meta           {result.meta_path}")
    print(f"package cache  jsd_solver/data/jsd_cache.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
