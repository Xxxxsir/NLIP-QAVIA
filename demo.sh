#!/usr/bin/env bash
# One-click guided demo of NLIP-QAVIA in the terminal (about one minute; offline: no language model, no API key).
#   Part 1  attacks against the baseline succeed
#   Part 2  the same attacks against NLIP-QAVIA are rejected, each with its reason code
#   Part 3  a new agent joins at runtime: registration, challenge, ticket, authenticated request
#   Part 4  key lifecycle: migration to post-quantum ML-DSA-65, revocation, recovery
# One-time setup (from the repository root): python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
# Then: ./demo.sh     (needs ports 8090 and 8100-8104 free; keys go to a temporary directory)
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  echo 'missing .venv: run the one-time setup at the top of demo.sh'
  exit 1
fi
exec .venv/bin/python -m scripts.guided_demo
