# Architecture

Everything runs in one process behind one ASGI app. The only moving parts are:

| Piece | File | Job |
|---|---|---|
| Token endpoint (`POST /token`) | `server.py` `_token_route` | Toy Authorization Server. Verifies a DPoP proof, mints a short-lived access token bound to the proof key's thumbprint. |
| Auth middleware | `auth_middleware.py` | Wraps `/mcp`. Enforces `bearer` **or** `dpop`. On success injects an `x-mcp-principal` header the tools read. |
| MCP server | `server.py` `build_mcp` | `MCPServer` (the mcp 2.x class formerly called `FastMCP`) exposing five payments tools over Streamable HTTP. |
| Crypto core | `crypto.py`, `dpop.py`, `tokens.py` | JWS/ES256, JWK + RFC 7638 thumbprint, DPoP proof create/verify, access-token mint/verify. Hand-rolled on `cryptography` so the wire format is visible. |
| Replay cache / nonce | `replay_cache.py`, `nonce.py` | `jti` seen-set; rotating server `DPoP-Nonce`. |
| Client | `client_auth.py`, `mcp_client.py` | `httpx2.Auth` implementations: fresh proof per request, automatic nonce retry. |
| Payment desk | `payments.py` | Sandbox merchant catalog, frozen carts, and the pay-once flow behind the tools. |
| Spend guard (`GUARD_ENABLED=1`) | `guard/` | `mandate.py` verifies user-signed mandates, `policy.py` decides one payment, `ledger.py` records spending in SQLite, `approvals.py` holds payments that wait for a person, `audit.py` writes the signed decision log, `enforce.py` finds the caller's mandate and words the refusal. |
| Tool pins (`GUARD_TOOL_PINS=1`) | `guard/tool_pins.py`, `guard/pinned_session.py` | Client side. Compares `tools/list` with the definitions the user signed, and withholds the rest from the agent. |

```mermaid
flowchart LR
    subgraph Client
      K[(private key)]
      A[DPoPAuth / BearerAuth\nhttpx2.Auth]
    end
    subgraph "ASGI app (one process)"
      T["POST /token\ntoy Authorization Server"]
      M[["DpopAuthMiddleware\nguards /mcp"]]
      S["MCPServer\nStreamable HTTP /mcp"]
      TOOLS{{"get_balance\ncreate_cart\nauthorize_payment\npayment_status\nwhoami"}}
      RC[(jti replay cache)]
      NM[(DPoP-Nonce)]
    end
    K --> A
    A -- "1 . DPoP proof" --> T
    T -- "access token\n(cnf.jkt = thumbprint)" --> A
    A -- "Authorization: DPoP <token>\nDPoP: <fresh proof>" --> M
    M <--> RC
    M <--> NM
    M -- "x-mcp-principal" --> S --> TOOLS
```

## Sequence — static bearer (`DPOP_MODE=bearer`)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant M as DpopAuthMiddleware
    participant S as MCP tool
    C->>M: POST /mcp  Authorization: Bearer toy-static-key...
    M->>M: constant-time compare to DEMO_STATIC_API_KEY
    M->>S: forward + x-mcp-principal {auth:"bearer", client_id:"static"}
    S-->>C: result
    Note over C,M: the same header works forever, from anywhere,<br/>for every caller — nothing ties it to a request or an identity
```

The constant-time compare is hygiene: it stops response timing from hinting at the key's
contents. It does not fix the static key's real weakness. Anyone who copies the key can use it.

## Sequence — DPoP (`DPOP_MODE=dpop`)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (holds private key)
    participant T as POST /token (AS)
    participant M as DpopAuthMiddleware (RS)
    participant S as MCP tool

    C->>T: POST /token  DPoP: proof(htm=POST, htu=/token)
    T-->>C: 401 use_dpop_nonce  + DPoP-Nonce: n1
    C->>T: POST /token  DPoP: proof(..., nonce=n1)
    T->>T: verify proof, read jkt = thumbprint(proof.jwk)
    T-->>C: access_token { cnf.jkt = jkt, exp = now+TTL }

    C->>M: POST /mcp  Authorization: DPoP <token>  DPoP: proof(htm,htu,ath,nonce=n1,jti)
    M->>M: verify_access_token(token)  (sig, aud, exp)
    M->>M: verify_proof: sig vs proof.jwk, htm/htu, iat, jti unseen, ath == H(token), nonce
    M->>M: assert thumbprint(proof.jwk) == token.cnf.jkt   ← the binding
    M->>S: forward + x-mcp-principal { auth:"dpop", client_id, jkt, scope }
    S-->>C: result (receipt names jkt)

    Note over M: replay the same proof → jti in cache → 401 invalid_dpop_proof<br/>steal token, no key → thumbprint mismatch → 401 invalid_token<br/>wait out TTL → 401 invalid_token (expired)
```

## Sequence — paying a cart with the guard on

```mermaid
sequenceDiagram
    autonumber
    participant S as authorize_payment
    participant G as guard
    participant L as SQLite ledger
    participant A as audit log
    S->>L: is this cart already paid by this caller?
    L-->>S: yes: return the first receipt, stop
    S->>G: find the mandate for the proven jkt, verify it
    S->>L: BEGIN IMMEDIATE (one writer at a time)
    L->>G: spending so far + frozen cart + time
    G-->>L: allow / needs_approval / deny
    L->>L: needs_approval: use a valid approval, or open a request
    L->>L: allow: insert the payment and receipt
    L->>A: append the signed line, wait for the disk
    L->>L: COMMIT, or roll back if the line failed
    L-->>S: receipt, or a refusal with no payment recorded
```

A committed row is the payment. Refusals before the transaction get their line too, and so do the other tools. Balances are computed from the same rows. With the
guard off, the mandate steps are skipped and the ledger still pays each cart once.

## An approval request

```mermaid
stateDiagram-v2
    [*] --> pending: authorize_payment, above the threshold
    pending --> approved: person signs with the user key
    pending --> denied: person refuses
    approved --> denied: person takes it back
    approved --> consumed: authorize_payment pays the cart
    pending --> expired: deadline
    approved --> expired: deadline
```

The person's command (`guard/approvals_cli.py`) is a separate process that opens the
same SQLite file. The server never holds the user's private key. It checks the signed
statement again before it pays.

## Where the principal comes from

The MCP server never re-does auth. The middleware resolves a principal and
passes it down as a request header; `server.py::_principal_from_ctx` reads it
via `ctx.headers` (mcp exposes the underlying Starlette request headers to
tools). `whoami` echoes it; `authorize_payment` embeds `jkt` in the signed
receipt, so a payment can be traced to the key that asked for it. With the guard on, the
same `jkt` selects the mandate.

See [`dpop-vs-bearer.md`](./dpop-vs-bearer.md) for the property-by-property
comparison and [`threat-model.md`](./threat-model.md) for how the
scenarios map to MCP-T1 and to AP2's mandates. For the commands, see [`usage.md`](./usage.md).
