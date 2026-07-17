#!/usr/bin/env bash
# Any language can do the same with an HTTP POST.
set -euo pipefail

URL="${1:-https://www.coinspot.com.au/register}"

curl -sS -X POST http://127.0.0.1:8191/solve \
  -H 'Content-Type: application/json' \
  -d "{\"url\":\"${URL}\"}" | python3 -m json.tool
