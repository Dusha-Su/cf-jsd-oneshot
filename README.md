# cf-jsd-oneshot / jsd-solver

**cf_clearance** generator for Cloudflare’s **JSD oneshot** challenge (magic-**253** wire format).

Easy Python API (same idea as [jsd-solver-nodejs](https://github.com/JonJon565/jsd-solver-nodejs)), plus a tiny **HTTP server** so Go, Rust, Node, PHP, etc. can call it with one JSON POST.

---

## Install

```bash
git clone https://github.com/YOUR_USER/cf-jsd-oneshot.git
cd cf-jsd-oneshot
pip install -e ".[all]"
```

`[all]` pulls `tls-client` + `curl_cffi` (browser-like TLS). Stdlib alone can fetch meta / encode bodies; real clearance usually needs one of those.

---

## Normal usage (Python)

```python
from jsd_solver import CloudflareJSDSolver

solver = CloudflareJSDSolver()
cf_clearance = solver.generate_cf_clearance("https://example.com/path")
print(cf_clearance)  # _xedK7.........
```

With proxy / custom UA:

```python
solver = CloudflareJSDSolver(
    proxy="http://user:pass@host:port",
    user_agent="Mozilla/5.0 ... Chrome/150.0.0.0 Safari/537.36",
)
cf_clearance = solver.generate_cf_clearance("https://example.com/path")
```

Structured result (cookies, meta, errors):

```python
result = CloudflareJSDSolver(proxy="...").solve("https://example.com/")
print(result.success, result.cf_clearance, result.cookie_header)
```

---

## Any language (HTTP API)

Start the server once:

```bash
python -m jsd_solver serve --port 8191
# or: jsd-solver serve --port 8191
```

### `POST /solve`

```json
{
  "url": "https://example.com/path",
  "proxy": "http://user:pass@host:port"
}
```

Response:

```json
{
  "success": true,
  "cf_clearance": "....",
  "cookies": {"cf_clearance": "....", "__cf_bm": "...."},
  "cookie_header": "cf_clearance=...; __cf_bm=...",
  "user_agent": "Mozilla/5.0 ...",
  "oneshot_url": "https://example.com/cdn-cgi/challenge-platform/...",
  "meta": { "alphabet": "...", "ray_id": "...", "t": 123 }
}
```

### Other endpoints

| Endpoint | Purpose |
|----------|---------|
| `POST /solve` | Full solve → `cf_clearance` |
| `POST /encode` | Meta + encoded oneshot body (you POST with your own TLS client) |
| `POST /meta` | Alphabet, oneshot path, ray, `t` only |
| `POST /update` | Download main.js + refresh local cache |
| `GET /health` | Liveness |

### curl

```bash
curl -s http://127.0.0.1:8191/solve \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/"}'
```

### Go

See [`examples/go_client.go`](examples/go_client.go):

```bash
python -m jsd_solver serve --port 8191 &
go run examples/go_client.go https://example.com/
```

### Rust

See [`examples/rust_client.rs`](examples/rust_client.rs) — same `POST /solve` JSON.

### Tip for native TLS stacks

If your Go/Rust client already impersonates Chrome, use **`/encode`** (or `/meta` + local encode) and POST the body yourself so JA3/JA4 matches your app — not the Python process.

---

## Extract script + auto-update

Downloads live `main.js`, extracts alphabet / oneshot path / platform, and writes a cache. Use this when Cloudflare rotates.

```bash
# one-shot
python update_jsd.py https://www.coinspot.com.au/register
# same via module:
python -m jsd_solver update https://www.coinspot.com.au/register

# auto-update loop (every 5 minutes)
python update_jsd.py https://www.coinspot.com.au/register --watch --interval 300
```

Writes:

| Path | Contents |
|------|----------|
| `cache/<host>/main.js` | Raw Cloudflare script |
| `cache/<host>/jsd_meta.json` | alphabet, oneshot_path, platform, sha256, last ray/`t` |
| `cache/latest.json` | Pointer to last successful update |
| `jsd_solver/data/jsd_cache.json` | Package fallback (stable fields only) |

`--watch` only prints `CHANGED` when **alphabet / oneshot path / platform** rotate (codec-breaking). Script hash / URL churn is logged as `info=` only.

---

## CLI

```bash
# print cf_clearance
python -m jsd_solver solve https://example.com/ --proxy 'http://user:pass@host:port'

# full JSON
python -m jsd_solver solve https://example.com/ --json

# alphabet / path / ray / t
python -m jsd_solver meta https://example.com/ --out meta.json

# extract main.js + update cache
python -m jsd_solver update https://example.com/
python -m jsd_solver update https://example.com/ --watch --interval 300

# encode body only
python -m jsd_solver encode https://example.com/ --out oneshot_body.txt

# decode a HAR/DevTools oneshot body → fingerprint
python -m jsd_solver decode oneshot_body.txt --meta meta.json --fingerprint-out fp.json

# HTTP API
python -m jsd_solver serve --host 127.0.0.1 --port 8191
```

---

## How it works

```
1. GET page          → __CF$cv$params { r, t }
2. GET main.js       → alphabet + oneshot path + platform (h/b|h/g)
3. Build JSON        → { t, lhr, api, c, payload: <fingerprint> }
4. encode_oneshot    → magic-253 binary frame (not LZString)
5. POST text/plain   → Set-Cookie: cf_clearance
```

Wire format details live in `jsd_solver/oneshot.py`. Alphabets **rotate** — never hardcode forever.

---

## Fingerprint

Default payload: `jsd_solver/data/fingerprint.json` (captured Chrome-like sensor object).

Best practice: capture a real oneshot from DevTools/HAR, then:

```bash
python -m jsd_solver decode captured.txt --meta meta.json --fingerprint-out my_fp.json
```

Pass it into the solver:

```python
import json
from jsd_solver import CloudflareJSDSolver

fp = json.load(open("my_fp.json"))
solver = CloudflareJSDSolver(fingerprint=fp, proxy="...")
```

TLS profile, User-Agent, and fingerprint should agree. Clearance is **IP-bound** — reuse the same proxy.

---

## Library extras

```python
from jsd_solver import encode_oneshot, decode_oneshot

body = encode_oneshot({"t": 1, "lhr": "about:blank", "api": False, "c": False, "payload": {}}, alphabet)
obj = decode_oneshot(body, alphabet)
```

Legacy flat scripts (`cf_oneshot.py`, `fetch_jsd_meta.py`) still work for low-level tooling.

---

## Layout

```
jsd_solver/          # pip package
  solver.py          # CloudflareJSDSolver
  server.py          # HTTP API
  oneshot.py         # magic-253 codec
  meta.py            # parse HTML / main.js
  client.py          # tls_client / curl_cffi / urllib
  data/fingerprint.json
examples/            # Python / Go / Rust / curl
```

---

## Limitations

- Sites differ; Cloudflare rotates scripts — extraction may need updates.
- `urllib` TLS ≠ Chrome. Prefer `tls_client` or `curl_cffi`.
- Does **not** solve Turnstile / interactive CAPTCHAs — only invisible JSD oneshot.
- For research / your own systems. Respect site ToS and law.
