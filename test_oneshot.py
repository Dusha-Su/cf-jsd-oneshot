#!/usr/bin/env python3
"""Unit tests for the magic-253 oneshot codec."""

from __future__ import annotations

from cf_oneshot import decode_oneshot, encode_oneshot

ALPHABET = "OzGtw98cKqRV$XQ45SWjsrEgpmBAbdH2foUJy1xnNk+3vhIZ6-ClLaPFeYDTuMi70"


def test_roundtrip_small() -> None:
    obj = {"t": 1, "lhr": "about:blank", "api": False, "c": False, "payload": {"a": 1}}
    assert decode_oneshot(encode_oneshot(obj, ALPHABET), ALPHABET) == obj
    print("  [PASS] roundtrip (uncompressed)")


def test_roundtrip_compressed() -> None:
    payload = {str(i): ["x" * 20, "y" * 20] for i in range(40)}
    obj = {"t": 99, "lhr": "about:blank", "api": False, "c": False, "payload": payload}
    body = encode_oneshot(obj, ALPHABET)
    assert decode_oneshot(body, ALPHABET) == obj
    assert len(body) < len(str(obj))
    print("  [PASS] roundtrip (compressed)")


def test_magic_header() -> None:
    from cf_oneshot import _b64_decode, _xor_crypt

    obj = {"t": 1, "lhr": "about:blank", "api": False, "c": False, "payload": {}}
    encoded = encode_oneshot(obj, ALPHABET)
    framed = _xor_crypt(_b64_decode(encoded, ALPHABET), ALPHABET)
    assert framed[0] == 253 and framed[1] == 1
    print("  [PASS] magic header 253 / version 1")


if __name__ == "__main__":
    print("cf_jsd_oneshot tests:")
    test_roundtrip_small()
    test_roundtrip_compressed()
    test_magic_header()
    print("\nAll tests passed.")
