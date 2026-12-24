# Threat model & how it maps to the notes

## MCP-T1 — Improper authentication & identity

Personal notes on **CoSAI WS4** (*MCP-Security*, *WS4 secure agentic design*)
define **MCP-T1** and list it in the top-12, with **"strong agent identity
(cryptographic workload identity)"** as the recommended control. The five
scenarios below are MCP-T1 seen from both sides:

| Scenario | Attacker capability | Server response | MCP-T1 facet |
|---|---|---|---|
| 1 `static_bearer_replay` | copied the static key | **accepts** — money moves, log says `"static"` | the vulnerability: shared secret, no sender/identity binding |
| 2 `dpop_happy_path` | — (control) | accepts; receipt names `jkt` | the control working: per-request proof-of-possession |
| 3 `dpop_stolen_token` | has the access token, not the key | `401 invalid_token` (thumbprint mismatch) | token theft neutralised by key binding |
| 4 `dpop_replayed_proof` | has token **and** a full valid proof | `401 invalid_dpop_proof` (jti replay / htu mismatch) | proof authorises one method+URI, once |
| 5 `dpop_token_expiry` | has a token, waits | `401 invalid_token` (expired) | short TTL caps the blast radius |

```mermaid
flowchart LR
    T1["MCP-T1\nimproper auth & identity"] --> C1["control: cryptographic\nworkload identity (WS4)"]
    C1 --> DPoP["DPoP proof-of-possession\n(RFC 9449)"]
    C1 --> WIF["Workload Identity Federation\n(MCP roadmap)"]
    C1 --> SSO["short-lived tokens per agent\n(Okta Agent SSO)"]
    DPoP --> S3[scenario 3]
    DPoP --> S4[scenario 4]
    DPoP --> S5[scenario 5]
```

Also touched, not solved here: **MCP-T10** (rate limits) — a short TTL bounds
abuse per token but there is no per-principal throttle; **MCP-T12**
(logging/auditability) — the audit log records the resolved principal per call,
which is the thing a `"static"` key cannot give you. Its lines are signed and
chained, see [`audit-log-schema.md`](./audit-log-schema.md).

## When the caller is genuine but should not pay

Scenarios 6 and 7 cover what authentication cannot: an agent with a valid key that was
talked into a payment. This applies when `GUARD_ENABLED=1`.

| Attempt | Server response |
|---|---|
| pay above the cap, or raise `max_amount` | `amount_above_max`; `max_amount` can only lower the limit |
| split the spend into small carts, also in parallel | `budget_exceeded`; check and record are one transaction |
| repeat `authorize_payment` | the first receipt, no second transfer |
| claim another merchant name or category | ignored; both come from the server's catalog |
| offset a price with a negative line | `cart_invalid` |
| point at a looser mandate | not possible; the proven key selects the mandate |
| probe for the limits | no numbers in results. Reason codes still differ, so repeated tries can narrow a limit down. They are visible in the audit log |
| get a cheap cart approved, then change or swap it | the approval is void or does not apply; it is signed over cart id, items hash, amount, payee, agent key and mandate |
| approve its own payment | no tool or route approves, and the statement must be signed by the mandate's issuer |
| mark a request approved in the database | `approval_invalid`; the signature is checked, not the state |
| use an approval twice, or after its deadline | it is used up in the same transaction as the payment, and the deadline is signed |
| use an approval to pass the budget, cap, payee list or expiry | those still deny; an approval lifts only the threshold |
| write a cart line that looks like the approval prompt | agent text is quoted ASCII on one line, and the signed facts come last |
| flood the person with requests | at most 5 wait per mandate, then `approval_queue_full` |
| pay while the log cannot be written | `audit_unavailable`; the line must be on disk before the payment commits |
| edit, remove, move or add a log line afterwards | `audit verify` names the first bad line. A cut at the end needs a saved head |

[`evals/results.md`](../evals/results.md) measures these attempts, and lists attacks that
still work.

## Mapping to AP2 (Google's Agent Payments Protocol)

The note frames AP2's **Mandates** as "the same idea one layer up": a signed,
bounded, after-the-fact-provable record of who authorised what.

| AP2 concept | Analogue in this prototype |
|---|---|
| **Intent Mandate** — signed rules bounding a future action (price caps, timing) | the access token: `scope` + `exp` + `cnf.jkt` bound the agent to a narrow, expiring capability |
| **Cart Mandate** — unchangeable "what you see is what you pay for" record | `create_cart` freezes line items and returns `items_hash`; `authorize_payment` refuses if `total > max_amount` and signs a receipt over the hash |
| "who authorised it / does it match intent / who's accountable" | the receipt's `authorized_by.jkt` + `proof_of_possession` flag — verifiable against the AS-issued token's `cnf.jkt` |

The names above are from AP2 v0.1. The mandates in `guard/` use the v0.2 names and
separate the user's key from the agent's. The server enforces them when the guard is on.

The prototype deliberately stops short of AP2 proper: no delegation chain and no
payment-network settlement. It shows the
*mechanism* (key-bound, short-lived, per-request-proven authority) that AP2,
Okta Agent SSO, and the MCP identity roadmap all build on.

## Residual risk in the toy itself

- The user's mandate key sits next to the agent's key in `.dev-keys/`. An agent
  that can read that folder can sign its own limits. The split between the two
  keys only holds when they live in different places.
- The guard trusts its files. Someone who can write to the mandate folder can put
  back an older mandate that has not expired. Someone who can delete the ledger
  resets all spending.
- Whoever can write to the audit log can cut lines off its end, or damage it to stop
  all payments. Whoever holds the server key can write a new one. A signed head kept
  on another host shows both for the lines before it.
- An approval is only as good as the reading. A person can still be persuaded by an
  honest-looking cart, and `approvals approve --yes` skips the question.
- The approval threshold looks at one payment at a time. Several payments below it need
  no person, and only the total budget limits them.
- The agent states item prices, so the guard limits how much is paid, not whether
  the price is fair.
- PEM keys on disk in `.dev-keys/`; compromise of the client host = compromise
  of the key (DPoP protects the token in transit / at the RS, not a fully owned
  client).
- Single-node in-memory replay cache and nonce store.
- `/token` has no client authentication — any holder of a key can get a token
  for any `client_id`/`scope` it asks for.
- DNS-rebinding protection is on (mcp default for localhost hosts) but TLS is
  not; run behind TLS for anything real.
