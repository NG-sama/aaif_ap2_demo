# DPoP proof-of-possession vs. a static bearer key

A static API key in a config file works for anyone who copies it, for any request,
until someone rotates it. This page compares that with DPoP, one property at a time.
It covers who is calling. What a caller may spend is the job of the guard, see the
[README](../README.md).

| Property | Static bearer key | DPoP (RFC 9449) | Demonstrated by |
|---|---|---|---|
| **Binding to the sender** | none — whoever holds the string is accepted | access token carries `cnf.jkt`; every request needs a proof signed by that key | scenario 3 |
| **Binding to the request** | none — same header for every method/URL | proof commits to `htm` + `htu`; server checks both | scenario 4 |
| **Replay** | unlimited | one-shot per `jti` inside the `iat` window; server may also pin a `DPoP-Nonce` | scenario 4 |
| **Lifetime / blast radius** | until someone notices and rotates | seconds (`DPOP_ACCESS_TOKEN_TTL`, default 30s) | scenario 5 |
| **Attribution in the audit log** | every caller is `"static"` | principal carries `client_id` + `jkt`; the payment receipt is signed over it | scenario 1 vs 2 |
| **Revocation granularity** | rotating the key breaks every client that shares it | drop one key's thumbprint / let its short token lapse; nothing else moves | scenarios 1, 5 |
| **Cost on the hot path** | one string compare | two ECDSA verifies (access token, proof) + thumbprint compare + replay-cache check per request | — |

## Cost on the hot path

Each `/mcp` request in DPoP mode verifies two signatures:

1. the access token, against the Authorization Server's key
   (`tokens.verify_access_token`);
2. the proof, against the public key in its own header (`dpop.verify_proof`).

This is per HTTP request, not per tool call. MCP session setup and teardown
requests pay it too. A `/token` request verifies only the proof, and a nonce
challenge adds a rejected attempt that pays the same verifies again.

Indicative timings, from one laptop-class x86 CPU (Intel Core Ultra 7 256V,
WSL2, Python 3.13, `cryptography` 50) with other work running:

| Measured, in process (no network) | Time |
|---|---|
| Whole DPoP check in the middleware | about 0.4–0.6 ms |
| One `jws_verify` | about 0.08–0.12 ms |
| Loading the AS key from its PEM file | about 0.03–0.04 ms |
| Whole static-bearer check | under 0.001 ms |

Two parts of that cost come from this prototype, not from DPoP:

- The AS key is read and parsed from disk on every request.
- The replay cache sweeps every entry on each check, so its cost grows with
  traffic. It took about 0.03 ms at 1,000 entries and 0.2–0.4 ms at 10,000.
  Entries live for 120 s by default.

## What a stolen credential buys an attacker

```mermaid
flowchart TD
    subgraph "Stolen static key"
      B1[capture key from log / config / proxy] --> B2[replay from any host]
      B2 --> B3[authorize payments indefinitely]
      B3 --> B4[audit log says only 'static']
    end
    subgraph "Stolen DPoP access token (no private key)"
      D1[capture Authorization: DPoP token] --> D2{mint a proof?}
      D2 -- "needs the private key" --> D3[thumbprint mismatch\n401 invalid_token]
      D1 --> D4[wait a few seconds]
      D4 --> D5[token expired\n401 invalid_token]
    end
    subgraph "Stolen DPoP token + captured proof"
      P1[replay exact bytes] --> P2[jti already seen\n401 invalid_dpop_proof]
      P1 --> P3[use against another route\nhtu/htm mismatch\n401 invalid_dpop_proof]
    end
```

## The mechanics you actually feel building it

1. **The proof is per-request.** In `client_auth.py::DPoPAuth.auth_flow` a fresh
   proof is minted for *every* outgoing HTTP request, because each MCP JSON-RPC
   message is its own POST. A bearer client sets one header and forgets it.
2. **The binding is two hashes that must match.** `thumbprint(proof.jwk)` from
   this request vs. `token.cnf.jkt` minted earlier. That single comparison
   (`auth_middleware.py`) is the whole idea.
3. **`ath` ties the proof to the token**, so a proof captured with token A
   cannot be paired with token B.
4. **The nonce is the server pinning freshness itself** instead of trusting the
   client clock — a `401 use_dpop_nonce` + `DPoP-Nonce` header, then one retry
   (`obtain_token` and `DPoPAuth` both handle it transparently). The nonce rotates
   every 5 minutes. The previous one still passes until the next rotation; anything
   older gets a new challenge (`nonce.py`).
5. **Short TTL does most of the risk reduction on its own.** Even without the
   key-binding, a 30-second token is a small window. Binding + TTL together are
   what make a leak a non-event.

## Honest limitations of this toy

- Keys live in `.dev-keys/` as plain PEM; no HSM, no attestation.
- The replay cache and nonce store are in-process — a real multi-node RS needs a
  shared store (`docs/DECISIONS.md`, decision 6).
- No refresh tokens, no client authentication at `/token`, no revocation list.
- `authorize_payment` "moves money" in a local SQLite file. The receipt is signed but there
  is no settlement, no counterparty verification — see the AP2 mapping in
  [`threat-model.md`](./threat-model.md).
