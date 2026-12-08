# NLIP-QAVIA: A Quantum-Resilient Agent Identity Framework for Secure Agent-to-Agent Communication over NLIP

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Python 3.14](https://img.shields.io/badge/python-3.14-blue.svg)
![Offline demo: no API key](https://img.shields.io/badge/demo-offline,_no_API_key_needed-green.svg)

This repository is the artifact of the SafeOSE '27 Open-Source AI Security Hackathon report
(co-located with NDSS 2027, Area 02: agent identity and authentication). It contains the reference
implementation, an independent second implementation, the JSON Schemas, the conformance vectors and
the scripts behind every number in the paper.


## Overview
<p align="center"><img src="assets/overview.png" width="900" alt="NLIP-QAVIA overview: (a) runtime agent registration and authentication, (b) key lifecycle management"></p>

<p align="center"><em>Figure 1. (a) Static agents are pinned in a registry; an agent that joins at runtime
proves possession of its key to the identity center and receives a ticket bound to one receiver.
(b) Each key has an epoch: an agent rotates its key, migrates to ML-DSA-65 and can be revoked, keeping its identifier.</em></p>



## Setup
```bash
git clone https://github.com/Xxxxsir/NLIP-QAVIA.git && cd NLIP-QAVIA
```
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```
```bash
./demo.sh
```
The guided demo runs in about 30 seconds and prints every step. Example:
```
 Attack               Baseline             NLIP-QAVIA
 Impersonation        ACCEPTED             rejected: invalid_signature
 Tampering            ACCEPTED             rejected: invalid_signature
 Replay               ACCEPTED             rejected: replay
 Expired message      ACCEPTED             rejected: stale_or_invalid_expiry
 Unknown sender       ACCEPTED             rejected: unknown_sender
 Forged handoff       ACCEPTED             rejected: invalid_signature
 Ticket forwarding    ACCEPTED             rejected: ticket_audience_mismatch
 Stolen ticket        ACCEPTED             rejected: invalid_signature
 Forged ticket        ACCEPTED             rejected: invalid_ticket_signature
 Role escalation      ACCEPTED             rejected: role_denied

 Runtime join (registration, challenge, ticket, request): passed
 Key lifecycle (rotation, migration, revocation, recovery): passed

Demo passed.
```
In between, Part 3 shows a runtime join step by step (key pair, registration, challenge, proof of
possession, ticket, offline ticket check, authenticated request, signed reply), and Part 4 the key
lifecycle (rotation to ML-DSA-65, a thief's retired key and ticket refused, revocation, recovery).

## Reproduce
### Major claims
- **(C1) Security, RQ1.** NLIP-QAVIA rejects all 22 attacks with the predicted reason code, identically
  with Ed25519 and with ML-DSA-65 keys; the baseline accepts 18 of the 20 it can receive (Table 1).
- **(C2) Credential lifecycle, RQ1.** A runtime agent rotates to ML-DSA-65, is revoked and recovered while
  no agent restarts; its retired key and tickets are refused (`invalid_signature`,
  `ticket_key_superseded`, `agent_revoked`, `ticket_revoked`).
- **(C3) Post-quantum cost, RQ2.** ML-DSA-65 signs about 10× slower than Ed25519 (278 vs. 28 µs), adds about
  1 ms per HTTP request, and grows a runtime sender's request from 1.1 to 17.9 kB (Table 3).
- **(C4) Cost of the security layer, RQ2.** Over a whole recovery, security and NLIP add 7.2 ms (Figure 3).
- **(C5) Interoperability, RQ3.** The two independent implementations agree on all 52 conformance vectors
  and on all 3,291 mutated messages and 1,000 random documents (Figure 5).
- **(C6) Live LLM agents, RQ3.** All 52 recoveries in 136 live runs were verified, and all 661
  schema-versioned messages written by LLM agents were valid (Table 5).

### Experiments
Run from the repository root with the environment of *Getting started*. Results go to `output/`.      Absolute timings vary with the machine; counts, verdicts and reason codes must match exactly.

| | Claim | Command | Time | Expected result |
|---|---|---|---|---|
| E1 | C1 | `.venv/bin/python -m scripts.attack_matrix --output output/attack_matrix.json` | 10 s | 22 attacks `as specified=True (ML-DSA-65: True)`; baseline accepts 18 of them. A 23rd row, `schema_downgrade_to_v0`, is the documented limitation (legacy messages without a schema skip schema validation) |
| E2 | C2 | `./demo.sh` | 30 s | `Key lifecycle ...: passed` |
| E3 | C3 | `.venv/bin/python -m scripts.bench_pq --output output/bench_pq.json` | 40 s | sign 28 vs. 278 µs; runtime request 1,067 vs. 17,897 bytes |
| E4 | C4 | `.venv/bin/python -m scripts.bench --output output/bench.json` | 40 s | per-message breakdown and HTTP latency of Figure 3 |
| E5 | C5 | see below | 10 s | `all 2 implementations match all 52 vectors`; `3000/3000 cases agree (3291 messages judged); canonical: 1000/1000 documents agree` |
| E6 | C6 | see *Live LLM runs* | hours, API cost | recoveries verified; messages schema-valid |

**E5: two independent implementations.** The second implementation (`interop/sdk_agent/`) is built on
the official [`nlip-sdk`](https://pypi.org/project/nlip-sdk/), with PyNaCl instead of `cryptography` and
its own canonical JSON encoder. It shares only `schemas/` with the reference implementation and runs in
its own environment:
```bash
python3 -m venv interop/sdk_agent/.venv && interop/sdk_agent/.venv/bin/pip install nlip-sdk==0.1.3 pynacl jsonschema httpx
```
```bash
.venv/bin/python -m nlip_qavia.conformance --output output/conformance/reference.json
```
```bash
interop/sdk_agent/.venv/bin/python interop/sdk_agent/conformance.py --output output/conformance/sdk.json
```
```bash
.venv/bin/python -m scripts.compare_conformance output/conformance/reference.json output/conformance/sdk.json
```
```bash
.venv/bin/python -m scripts.differential_test --cases 3000 --seed 562 --output output/differential.json
```

**E6: live LLM runs.** Without offline mode, the specialists are LLM agents (OpenAI Agents SDK). Any
OpenAI-compatible endpoint works; the paper used `deepseek-v4-flash` by default.
```bash
export QAVIA_LLM_BASE_URL=<endpoint> QAVIA_LLM_API_KEY=<key> QAVIA_LLM_MODEL=deepseek-v4-flash
```
```bash
.venv/bin/python -m scripts.live_evaluation --configs main --repeats 5 --output-dir output/live
```
Add `sweep --sweep-models <m1,m2,...>` and `mixed --mixed-models <agent=model,...>` to the configurations
for the other models of Table 5. Model outputs and latencies vary between runs.

## Running the system by hand
Start the secure deployment (four static agents, the identity center, and a Helper that joins at runtime):
```bash
QAVIA_OFFLINE=1 QAVIA_WIRE=nlip .venv/bin/python -m nlip_qavia.launch_agents --mode secure
```
`--mode insecure` starts the baseline instead. In a second terminal:
```bash
export QAVIA_OFFLINE=1 QAVIA_WIRE=nlip
```
```bash
.venv/bin/python -m nlip_qavia.cli solve --secure --output output/recovery.json
```
```bash
.venv/bin/python -m nlip_qavia.cli attack --secure --output output/impersonation.json
```
Manage a runtime identity while every agent keeps running. `join_agent` registers a new Helper key and
then serves the Helper, so run it in a third terminal (with the same `export`):
```bash
.venv/bin/python -m nlip_qavia.join_agent --agent helper-agent --role helper --port 8105
```
Then, back in the second terminal:
```bash
.venv/bin/python -m nlip_qavia.manage_identity rotate --agent helper-agent --key-algorithm ml-dsa-65
```
```bash
.venv/bin/python -m nlip_qavia.manage_identity revoke --agent helper-agent
```
`join_agent` joins or recovers an agent with a new key; `rotate` is signed by the agent's current key;
`revoke` is an operator action.

| Environment variable | Effect |
|---|---|
| `QAVIA_OFFLINE=1` | offline mode: fixed tool calls instead of model calls |
| `QAVIA_WIRE=nlip` | send ECMA-430 NLIP messages carrying schema-versioned envelopes |
| `QAVIA_KEY_ALGORITHM` | algorithm of new keys: `ed25519` (default) or `ml-dsa-65` |
| `QAVIA_IDENTITY_DIR` | keys, trust registry and operator token (default `runtime/identities`) |
| `QAVIA_LLM_MODEL`, `QAVIA_LLM_BASE_URL`, `QAVIA_LLM_API_KEY` | live mode endpoint |

## Repository structure
```
nlip_qavia/                reference implementation
  communication/           NLIP wire (ECMA-430), client, server with the ordered admission checks
  security/                canonical JSON, Ed25519 and ML-DSA-65 signing, tickets, key lifecycle,
                           role policy, delegation
  identity_center.py       registration, challenge-response tickets, rotation, revocation, key status
  join_agent.py            operator tool: join or recover an agent at runtime
  manage_identity.py       rotate or revoke a runtime identity
  launch_agents.py         start a deployment (secure or baseline)
  agents/, crypto/         case-study agents (offline or LLM) and the RSA mathematics
interop/sdk_agent/         independent implementation on the official nlip-sdk
schemas/                   JSON Schemas: core/ (generic) and rsa/ (case study); REASON_CODES.md
conformance/               vectors-1.0.json: 9 canonical-form and 43 message vectors with expected verdicts
scripts/                   guided demo and the experiments E1-E6
docs/figures/              figures of this README
```

**Case study.** Agents recover an RSA plaintext with the Franklin–Reiter related-message attack (e = 3).
Four agents are static (Planner :8100, Algebra :8101, Number Theory :8102, Verifier :8103); a Helper
(:8104) and an external Auditor join at runtime. The workflow exercises static and runtime senders,
delegation, ownership handoff and third-party audit, and its result is machine-checkable.



## License
[Apache License 2.0](LICENSE).
