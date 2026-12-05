# NLIP-QAVIA

**A quantum-resilient agent identity framework for secure agent-to-agent communication over NLIP.**

The Natural Language Interaction Protocol (NLIP, ECMA-430–434) lets independently built AI agents
exchange messages. Its HTTPS binding authenticates *endpoints*, not *agents*: many agents can share an
endpoint, and the sender id inside a message is only a claim. NLIP-QAVIA binds every NLIP message to
the agent that sent it, without changing NLIP itself.

- **Signed messages, checked in a fixed order.** Every NLIP message carries a signed JSON envelope as
  its content. A receiver checks content, recipient, sender identity and signature, then schema, and
  returns the first failure as a stable reason code. The language model runs only after every check passes.
- **Agents that join at runtime.** Agents provisioned at launch are pinned in a registry. A new agent
  proves possession of its key to an identity center (challenge-response) and receives a short-lived,
  receiver-bound, holder-of-key ticket, which receivers verify offline. No running agent restarts.
- **Key lifecycle and post-quantum migration.** Each key has an epoch. An agent rotates its own key,
  migrates from Ed25519 to post-quantum ML-DSA-65 (FIPS 204) and keeps its identifier; the operator
  revokes and recovers it. Receivers enforce this through a key-status list the center signs.
- **Two independent implementations.** A second agent, written separately on the official
  [`nlip-sdk`](https://pypi.org/project/nlip-sdk/) with PyNaCl and its own canonical JSON, shares only
  the JSON Schemas with the reference implementation.

Submission to the SafeOSE '27 Open-Source AI Security Hackathon (NDSS 2027), Area 02 (agent identity
and authentication).

## Results at a glance
| | |
|---|---|
| Security | all 22 attacks rejected with the expected reason code, with Ed25519 and with ML-DSA-65 keys; the baseline accepts 18 of the 20 it can receive |
| Interoperability | both implementations agree on all 52 conformance vectors and on 3,291 mutated messages |
| Live LLM runs | 136 runs with five models; all 52 recoveries verified, all 661 schema-versioned messages valid |
| Cost | 7.2 ms per recovery (0.026% of a 28.1 s live run); ML-DSA-65 adds about 1 ms per request |

## Quick start (offline, no language model, no API key)
Tested with Python 3.14 on macOS.
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```
```bash
./demo.sh
```
The guided demo takes about 30 seconds. It needs ports 8090 and 8100–8104 free, keeps its keys in a
temporary directory, and exits non-zero if any outcome differs from the expected one.

| part | what the terminal shows |
|---|---|
| 1 | ten attacks against the baseline, which trusts the claimed `sender_id`: all **accepted** |
| 2 | the same attacks against NLIP-QAVIA: all **rejected**, each with its reason code |
| 3 | a new agent joins at runtime: key pair, registration, challenge, proof of possession, ticket, offline ticket check, authenticated request, signed reply bound to the request |
| 4 | key lifecycle: rotation to ML-DSA-65, a thief's retired key and ticket refused, revocation, recovery |

## How it works
The case study is a multi-agent system that recovers an RSA plaintext with the Franklin–Reiter
related-message attack (e = 3). Each agent is a separate FastAPI process with its own key, receiving
NLIP messages at `POST /nlip` on 127.0.0.1.

| agent | role | identity |
|---|---|---|
| `planner-agent` :8100 | coordinates | static: pinned at launch |
| `algebra-agent` :8101 | builds the polynomials | static |
| `number-theory-agent` :8102 | computes the gcd | static |
| `verifier-agent` :8103 | checks the candidate | static |
| `helper-agent` :8104 | may be delegated one gcd | runtime: joins with a ticket |
| auditor (`interop/sdk_agent`) | checks the published result | runtime, independent implementation |
| identity center :8090 | registration, tickets, rotation, revocation, key status | |

A receiver admits a request only after these checks, in this order:
1. NLIP content and recipient;
2. canonical profile;
3. sender identity: pinned key, or a ticket (center signature, lifetime, audience, subject, key status);
4. envelope signature, replay, freshness;
5. schema;
6. role policy, delegation and handoff rules; then the agent runs.

Every answer, including a rejection, is a signed reply bound to the exact request by `in_reply_to` and a
SHA-256 `request_digest`. Reason codes are listed in [`schemas/REASON_CODES.md`](schemas/REASON_CODES.md).

## Repository layout
```
demo.sh                  guided terminal demo (scripts/guided_demo.py)
src/mathsecnet/          reference implementation
  communication/         NLIP wire, client (send, verify_reply), server (/nlip, ordered checks)
  security/              identities, canonical JSON, signing (Ed25519, ML-DSA-65), tickets,
                         key lifecycle, policy, delegation
  identity_center.py     registration, challenge-response tickets, directory, rotation, revocation, key status
  join_agent.py          operator tool: join (or recover) an agent at runtime
  manage_identity.py     rotate an agent's key, revoke an agent
  launch_agents.py       starts the agents (secure mode: also the center and the Helper)
  agents/, crypto/       agent logic (offline driver or LLM agents) and the RSA math
  cli.py                 run the workflow and the attacks
schemas/                 JSON Schemas: core/ (generic) and rsa/ (case study); reason codes
interop/sdk_agent/       independent auditor on the official nlip-sdk (own venv)
scripts/                 demo, attack matrix, benchmarks, differential test, live evaluation
```

## Running components by hand
From the repository root. Start the secure deployment in one terminal (`--mode insecure` starts the
deliberately vulnerable baseline):
```bash
MATHSECNET_OFFLINE=1 MATHSECNET_WIRE=nlip .venv/bin/python -m src.mathsecnet.launch_agents --mode secure
```
In a second terminal:
```bash
export MATHSECNET_OFFLINE=1 MATHSECNET_WIRE=nlip
```
```bash
.venv/bin/python -m src.mathsecnet.cli status
```
A secure recovery, then an impersonation attempt that is rejected:
```bash
.venv/bin/python -m src.mathsecnet.cli solve --secure --output output/recovery.json
```
```bash
.venv/bin/python -m src.mathsecnet.cli attack --secure --output output/impersonation.json
```
Rejoin the Helper with a new key on a new port while everything keeps running:
```bash
.venv/bin/python -m src.mathsecnet.join_agent --agent helper-agent --role helper --port 8105
```
Rotate the Helper's key to ML-DSA-65 (tickets for the old key epoch are then refused):
```bash
.venv/bin/python -m src.mathsecnet.manage_identity rotate --agent helper-agent --key-algorithm ml-dsa-65
```
Revoke the Helper (the `join_agent` command above recovers it with a new key):
```bash
.venv/bin/python -m src.mathsecnet.manage_identity revoke --agent helper-agent
```
Run the whole deployment on ML-DSA-65 with a fresh identity directory:
```bash
MATHSECNET_KEY_ALGORITHM=ml-dsa-65 MATHSECNET_IDENTITY_DIR=output/pq-identities MATHSECNET_OFFLINE=1 .venv/bin/python -m src.mathsecnet.launch_agents --mode secure
```
The independent auditor runs in its own environment, without the reference code. With the secure
deployment and the recovery above still running:
```bash
python3 -m venv interop/sdk_agent/.venv && interop/sdk_agent/.venv/bin/pip install nlip-sdk==0.1.3 pynacl jsonschema httpx
```
```bash
.venv/bin/python -c "import json; from src.mathsecnet.crypto.fixture import PUBLIC; json.dump(PUBLIC, open('output/rsa_public.json', 'w'))"
```
```bash
interop/sdk_agent/.venv/bin/python interop/sdk_agent/auditor.py --task-result output/recovery.json --public-params output/rsa_public.json --trust-registry runtime/identities/public_registry.json --admin-token-file runtime/identities/control_token --output output/sdk_auditor_report.json
```

| environment variable | effect |
|---|---|
| `MATHSECNET_OFFLINE=1` | deterministic offline driver; no model calls |
| `MATHSECNET_WIRE=nlip` | send NLIP messages carrying schema-versioned envelopes (default: bare envelopes) |
| `MATHSECNET_IDENTITY_DIR` | keys, trust registry and control token (default `runtime/identities`) |
| `MATHSECNET_KEY_ALGORITHM` | algorithm of new keys: `ed25519` (default) or `ml-dsa-65` |

**Live mode.** Without `MATHSECNET_OFFLINE=1` the specialists are LLM agents (OpenAI Agents SDK). Set
`MATHSECNET_LLM_MODEL` (required), `MATHSECNET_LLM_BASE_URL` and `MATHSECNET_LLM_API_KEY` for any
OpenAI-compatible endpoint. Every security check completes before a model is called.

## Security notes
- `runtime/` holds private keys and the operator control token. It is git-ignored; never commit it.
- The insecure mode accepts forged messages by design, to show what goes wrong without NLIP-QAVIA.
- Not provided: TLS (services bind to 127.0.0.1 only), persistent replay stores and identity-center
  state, rotation of static keys (they are pinned out of band).

## License
[Apache License 2.0](LICENSE). The code extends a course lab on secure collaborative RSA cryptanalysis.
