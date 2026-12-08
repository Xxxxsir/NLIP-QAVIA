# NLIP-QAVIA: A Quantum-Resilient Agent Identity Framework for Secure Agent-to-Agent Communication over NLIP

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Python 3.14](https://img.shields.io/badge/python-3.14-blue.svg)
![Offline demo: no API key](https://img.shields.io/badge/demo-offline,_no_API_key_needed-green.svg)

This repository is the artifact of the SafeOSE '27 Open-Source AI Security Hackathon report
(Area 02: agent identity and authentication). It contains the reference
implementation, an independent second implementation, the JSON Schemas, the conformance vectors and
the scripts behind every number in the paper.


## Overview
<p align="center"><img src="assets/overview.png" width="900" alt="NLIP-QAVIA overview: (a) runtime agent registration and authentication, (b) key lifecycle management"></p>

<p align="center"><em>Figure 1. (a) Static agents are pinned in a registry; an agent that joins at runtime
proves possession of its key to the identity center and receives a ticket bound to one receiver.
(b) Each key has an epoch: an agent rotates its key, migrates to ML-DSA-65 and can be revoked, keeping its identifier.</em></p>

## Repository structure
```
nlip_qavia/                reference implementation
  communication/           NLIP wire, client, server with the ordered admission checks
  security/                canonical JSON, signing, tickets, key lifecycle, role policy, delegation
  identity_center.py       registration, challenge-response tickets, rotation, revocation, key status
  join_agent.py            operator tool: join or recover an agent at runtime
  manage_identity.py       rotate or revoke a runtime identity
  launch_agents.py         start a deployment
  agents/                  case-study agents
  crypto/                  the RSA mathematics
interop/sdk_agent/         independent implementation on the official nlip-sdk
schemas/                   JSON Schemas: core/ (generic) and rsa/ (case study)
conformance/               vectors-1.0.json: 9 canonical-form and 43 message vectors with expected verdicts
scripts/                   guided demo and the experiments E1-E6
```

## Setup
Download the code and install the dependencies into a virtual environment (Python 3.14 tested):
```bash
git clone https://github.com/Xxxxsir/NLIP-QAVIA.git && cd NLIP-QAVIA
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```
Then run the guided demo. It needs no API key: an offline mode replaces the language models with fixed
tool calls. In about 30 seconds it attacks the baseline and NLIP-QAVIA with the same ten attacks, walks
a new agent through joining at runtime, and takes it through its key lifecycle, printing every step:
```bash
./demo.sh
```
Its last screen should be:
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
Each experiment below reproduces one claim. Run them from the repository root after *Setup*; each writes
its results to `output/`. Timings vary with the machine, but counts, verdicts and reason codes must
match exactly. E1–E5 are offline (no API key) and take under a minute each.

| | Claim | What it runs | Time |
|---|---|---|---|
| E1 | C1 | every attack against the baseline and NLIP-QAVIA (Ed25519 and ML-DSA-65) | 10 s |
| E2 | C2 | one runtime agent through rotation, migration, revocation and recovery | 30 s |
| E3 | C3 | the same costs and sizes with Ed25519 and with ML-DSA-65 keys | 40 s |
| E4 | C4 | the cost of each security step, and of a whole recovery | 40 s |
| E5 | C5 | both implementations on the conformance vectors and on mutated messages | 10 s |
| E6 | C6 | the full system with real LLM agents | hours; needs an API key |

**E1: attacks (C1).** Starts the baseline and NLIP-QAVIA (once with Ed25519 keys, once with ML-DSA-65
keys) on localhost and sends each attack of Table 1 end to end. An attack counts as stopped only if it
is rejected with the reason code the specification predicts.
```bash
.venv/bin/python -m scripts.attack_matrix --output output/attack_matrix.json
```
*Expected:* 22 rows end in `as specified=True (ML-DSA-65: True)`, and the baseline accepts 18 of them.
A 23rd row, `schema_downgrade_to_v0`, is accepted by both systems: it is the documented limitation that
legacy messages without a schema skip schema validation.

**E2: credential lifecycle (C2).** Part 4 of the guided demo takes one runtime agent from Ed25519 to
ML-DSA-65, then revokes and recovers it while every other agent keeps running; a thief retries the
retired key and ticket after each step.
```bash
./demo.sh
```
*Expected:* `Key lifecycle (rotation, migration, revocation, recovery): passed`.

**E3: post-quantum cost (C3).** Measures signing, verification, message admission, HTTP round trips,
a whole recovery and message sizes, first with Ed25519 keys and then with ML-DSA-65 keys everywhere
(Table 3).
```bash
.venv/bin/python -m scripts.bench_pq --output output/bench_pq.json
```
*Expected:* signing takes about 28 µs with Ed25519 and 278 µs with ML-DSA-65; a runtime sender's
request is 1,067 bytes and 17,897 bytes.

**E4: cost of the security layer (C4).** Measures each step a receiver performs (canonicalization,
signature, schema, ticket), HTTP latency against the baseline, and a whole recovery (Figure 3).
```bash
.venv/bin/python -m scripts.bench --output output/bench.json
```
*Expected:* schema validation dominates processing one message (about 0.28 of 0.37 ms); a request over
local HTTP costs 1–2 ms more than the baseline (7.0 vs. 5.6 ms in the paper), and a whole recovery
gains a few milliseconds (7.2 ms in the paper).

**E5: two independent implementations (C5).** The second implementation in `interop/sdk_agent/` was
written separately on the official [`nlip-sdk`](https://pypi.org/project/nlip-sdk/), with PyNaCl instead
of `cryptography` and its own canonical JSON encoder; it shares only `schemas/` with `nlip_qavia/`. The
script gives it its own environment on the first run, lets both implementations judge the 52
conformance vectors and compares their verdicts, then runs the differential test: 3,000 valid messages
mutated at random (sender, recipient, times, signature, schema, payload, ticket) and 1,000 random
documents, each judged by both.
```bash
scripts/interop_check.sh
```
*Expected:* `all 2 implementations match all 52 vectors` and
`3000/3000 cases agree (3291 messages judged); canonical: 1000/1000 documents agree`.

**E6: live LLM runs (C6).** Replaces the offline driver with real LLM agents (OpenAI Agents SDK) and runs
recoveries, recoveries with handoff, delegation, the baselines and the SDK auditor against live replies.
It needs an OpenAI-compatible endpoint; the paper used `deepseek-v4-flash` and four other models.
First point the agents at your endpoint:
```bash
export QAVIA_LLM_BASE_URL=<endpoint> QAVIA_LLM_API_KEY=<key> QAVIA_LLM_MODEL=deepseek-v4-flash
```
Then run five repetitions of every workflow with that model:
```bash
.venv/bin/python -m scripts.live_evaluation --configs main --repeats 5 --output-dir output/live
```
*Expected:* every recovery is verified and every schema-versioned message is valid; one line per run
goes to `output/live/runs.jsonl`. Latencies and model call counts vary with the model. For the other
rows of Table 5, add `sweep --sweep-models <m1,m2,...>` or `mixed --mixed-models <agent=model,...>`
to `--configs`.

## Running the system by hand
To try the system yourself rather than reproduce the paper, start a deployment and drive it from a
second terminal. **Terminal 1** starts the four static agents, the identity center, and a Helper that
joins at runtime, and keeps them running (`--mode insecure` starts the baseline instead):
```bash
QAVIA_OFFLINE=1 QAVIA_WIRE=nlip .venv/bin/python -m nlip_qavia.launch_agents --mode secure
```
**Terminal 2** first sets the same mode:
```bash
export QAVIA_OFFLINE=1 QAVIA_WIRE=nlip
```
Run one RSA recovery through the agents; the signed result is written to `output/recovery.json`:
```bash
.venv/bin/python -m nlip_qavia.cli solve --secure --output output/recovery.json
```
Send a message that claims to come from the Number Theory agent but is signed by a rogue agent; the
Planner rejects it with `invalid_signature`:
```bash
.venv/bin/python -m nlip_qavia.cli attack --secure --output output/impersonation.json
```
**Terminal 3** joins the Helper again with a fresh key on a new port while nothing restarts. The command
registers the key at the identity center and then keeps serving the Helper (set the same `export` first):
```bash
.venv/bin/python -m nlip_qavia.join_agent --agent helper-agent --role helper --port 8105
```
Back in **terminal 2**, the Helper rotates to a post-quantum ML-DSA-65 key (its current key signs the
change), and tickets for the old key are refused from then on:
```bash
.venv/bin/python -m nlip_qavia.manage_identity rotate --agent helper-agent --key-algorithm ml-dsa-65
```
The operator revokes the Helper: it gets no more tickets, and receivers refuse the ones it holds.
Running the `join_agent` command again recovers it with a new key:
```bash
.venv/bin/python -m nlip_qavia.manage_identity revoke --agent helper-agent
```
Settings, all optional except in live mode:

| Environment variable | Effect |
|---|---|
| `QAVIA_OFFLINE=1` | offline mode: fixed tool calls instead of model calls |
| `QAVIA_WIRE=nlip` | send ECMA-430 NLIP messages carrying schema-versioned envelopes |
| `QAVIA_KEY_ALGORITHM` | algorithm of new keys: `ed25519` (default) or `ml-dsa-65` |
| `QAVIA_IDENTITY_DIR` | keys, trust registry and operator token (default `runtime/identities`) |
| `QAVIA_LLM_MODEL`, `QAVIA_LLM_BASE_URL`, `QAVIA_LLM_API_KEY` | live mode endpoint |


**Case study.** Agents recover an RSA plaintext with the Franklin–Reiter related-message attack (e = 3).
Four agents are static (Planner :8100, Algebra :8101, Number Theory :8102, Verifier :8103); a Helper
(:8104) and an external Auditor join at runtime. The workflow exercises static and runtime senders,
delegation, ownership handoff and third-party audit, and its result is machine-checkable.



## License
[Apache License 2.0](LICENSE).
