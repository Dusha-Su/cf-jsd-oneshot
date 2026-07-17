"""Backward-compatible re-export of the oneshot codec. """

from jsd_solver.oneshot import (  # noqa: F401
    decode_oneshot,
    encode_oneshot,
    _b64_decode,
    _b64_encode,
    _xor_crypt,
)

__all__ = ["encode_oneshot", "decode_oneshot"]
