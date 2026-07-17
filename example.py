#!/usr/bin/env python3
"""Demo: encode a JSD oneshot body and roundtrip-decode it."""

from __future__ import annotations

import json
from pathlib import Path

from cf_oneshot import decode_oneshot, encode_oneshot

# Example alphabet captured from main.js (rotates — always parse live).
ALPHABET = "OzGtw98cKqRV$XQ45SWjsrEgpmBAbdH2foUJy1xnNk+3vhIZ6-ClLaPFeYDTuMi70"

HERE = Path(__file__).resolve().parent


def main() -> None:
    fingerprint = json.loads((HERE / "example_fingerprint.json").read_text())
    body = {
        "t": 1784249274,
        "lhr": "about:blank",
        "api": False,
        "c": False,
        "payload": fingerprint,
    }

    encoded = encode_oneshot(body, ALPHABET)
    decoded = decode_oneshot(encoded, ALPHABET)

    print("encoded length:", len(encoded))
    print("encoded prefix:", encoded[:64], "...")
    print("roundtrip ok:", decoded["t"] == body["t"] and "payload" in decoded)
    print("payload keys:", len(decoded["payload"]))


if __name__ == "__main__":
    main()
