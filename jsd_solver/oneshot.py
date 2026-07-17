"""
Cloudflare JSD oneshot binary codec (magic 253).

Format:
  1. UTF-8 JSON bytes
  2. Optional raw DEFLATE when len >= 128 and compressed size is smaller
  3. Header: [253, 1, flag] where flag=1 if compressed
  4. XOR keystream: FNV-1a(alphabet) seed, then xorshift mix per byte;
     key_byte = (state >>> 24) ^ alphabet.charCodeAt(i % 64)
  5. Custom base64 using the 64-symbol alphabet from main.js
"""

from __future__ import annotations

import json
import zlib


_FNV_OFFSET = 2166136261
_FNV_PRIME = 16777619
_FNV_ZERO_REPLACEMENT = 2779062077
_MAGIC = 253
_VERSION = 1
_COMPRESS_MIN = 128


def _fnv1a(text: str) -> int:
    h = _FNV_OFFSET
    for ch in text:
        h ^= ord(ch)
        h = (h * _FNV_PRIME) & 0xFFFFFFFF
    return _FNV_ZERO_REPLACEMENT if h == 0 else h


def _mix(state: int) -> int:
    state ^= (state << 13) & 0xFFFFFFFF
    state &= 0xFFFFFFFF
    state ^= (state >> 17) & 0xFFFFFFFF
    state ^= (state << 5) & 0xFFFFFFFF
    return state & 0xFFFFFFFF


def _xor_crypt(data: bytes, alphabet: str) -> bytes:
    if len(alphabet) < 64:
        raise ValueError("oneshot alphabet must be at least 64 chars")
    state = _fnv1a(alphabet)
    out = bytearray(data)
    for i in range(len(out)):
        state = _mix(state)
        out[i] ^= ((state >> 24) ^ ord(alphabet[i % 64])) & 0xFF
    return bytes(out)


def _b64_encode(data: bytes, alphabet: str) -> str:
    alpha = alphabet[:64]
    out: list[str] = []
    n = len(data)
    rem = n % 3
    main = n - rem
    for i in range(0, main, 3):
        val = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2]
        out.append(alpha[(val >> 18) & 63])
        out.append(alpha[(val >> 12) & 63])
        out.append(alpha[(val >> 6) & 63])
        out.append(alpha[val & 63])
    if rem == 1:
        val = data[main] << 16
        out.append(alpha[(val >> 18) & 63])
        out.append(alpha[(val >> 12) & 63])
    elif rem == 2:
        # Match CF: (b1 << 8) | (b0 << 16)
        val = (data[main + 1] << 8) | (data[main] << 16)
        out.append(alpha[(val >> 18) & 63])
        out.append(alpha[(val >> 12) & 63])
        out.append(alpha[(val >> 6) & 63])
    return "".join(out)


def _b64_decode(text: str, alphabet: str) -> bytes:
    alpha = alphabet[:64]
    rev = {ch: i for i, ch in enumerate(alpha)}
    out = bytearray()
    i = 0
    n = len(text)
    while i + 4 <= n:
        try:
            val = (
                (rev[text[i]] << 18)
                | (rev[text[i + 1]] << 12)
                | (rev[text[i + 2]] << 6)
                | rev[text[i + 3]]
            )
        except KeyError as exc:
            raise ValueError(f"invalid oneshot alphabet char: {exc}") from exc
        out.append((val >> 16) & 0xFF)
        out.append((val >> 8) & 0xFF)
        out.append(val & 0xFF)
        i += 4
    rem = n - i
    if rem == 2:
        val = (rev[text[i]] << 18) | (rev[text[i + 1]] << 12)
        out.append((val >> 16) & 0xFF)
    elif rem == 3:
        val = (rev[text[i]] << 18) | (rev[text[i + 1]] << 12) | (rev[text[i + 2]] << 6)
        out.append((val >> 16) & 0xFF)
        out.append((val >> 8) & 0xFF)
    elif rem != 0:
        raise ValueError(f"invalid oneshot body length remainder {rem}")
    return bytes(out)


def _raw_deflate(data: bytes) -> bytes:
    compressor = zlib.compressobj(level=zlib.Z_DEFAULT_COMPRESSION, wbits=-15)
    return compressor.compress(data) + compressor.flush()


def _raw_inflate(data: bytes) -> bytes:
    return zlib.decompress(data, wbits=-15)


def encode_oneshot(payload: dict | str, alphabet: str) -> str:
    """Encode a oneshot JSON object (or JSON string) to the CF binary body."""
    if isinstance(payload, str):
        raw = payload.encode("utf-8")
    else:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    flag = 0
    data = raw
    if len(raw) >= _COMPRESS_MIN:
        compressed = _raw_deflate(raw)
        if len(compressed) < len(raw):
            data = compressed
            flag = 1

    framed = bytes((_MAGIC, _VERSION, flag)) + data
    return _b64_encode(_xor_crypt(framed, alphabet), alphabet)


def decode_oneshot(body: str, alphabet: str) -> dict:
    """Decode a oneshot body to the JSON object."""
    framed = _xor_crypt(_b64_decode(body, alphabet), alphabet)
    if len(framed) < 3 or framed[0] != _MAGIC:
        raise ValueError(f"bad oneshot magic: {framed[:3]!r}")
    flag = framed[2]
    data = framed[3:]
    if flag == 1:
        data = _raw_inflate(data)
    elif flag != 0:
        raise ValueError(f"unsupported oneshot flag: {flag}")
    return json.loads(data.decode("utf-8"))
