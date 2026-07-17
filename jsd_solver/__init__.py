"""
jsd-solver — Cloudflare JSD oneshot (magic-253) for Python + any language via HTTP.

Quick use (like jsd-solver-nodejs):

    from jsd_solver import CloudflareJSDSolver
    cf_clearance = CloudflareJSDSolver().generate_cf_clearance("https://example.com/")
"""

from .oneshot import decode_oneshot, encode_oneshot
from .solver import CloudflareJSDSolver, SolveResult, generate_cf_clearance
from .updater import load_cached_meta, update_jsd

__all__ = [
    "CloudflareJSDSolver",
    "SolveResult",
    "generate_cf_clearance",
    "encode_oneshot",
    "decode_oneshot",
    "update_jsd",
    "load_cached_meta",
]

__version__ = "1.0.0"
