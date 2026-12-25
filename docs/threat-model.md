# Threat model

## MCP-T1 — Improper authentication & identity

**MCP-T1** is the first of the twelve threat categories in the CoSAI WS4 paper on MCP security
(see [`references.md`](./references.md)). The control used here is strong agent identity:
a key the agent proves on each request. Scenarios 1 to 5 show MCP-T1 from both sides:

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

## When the server changes its tools

This is OWASP [MCP03:2025, Tool Poisoning](https://owasp.org/www-project-mcp-top-10/), in the form
of a change after approval. The server is the attacker, so the check is in the client. It
applies when `GUARD_TOOL_PINS=1`. Scenario 8 shows it.

| Attempt | Client response |
|---|---|
| change a description, schema, annotation or unknown field | `tool_definition_changed`; the tool is hidden and not called |
| add an invisible or look-alike character | the same. The diff names the character |
| add a new tool that claims to replace another | `tool_not_pinned`; hidden until the user signs it |
| list a second tool under an approved name | `tool_name_duplicate`; neither is used |
| change the list without a notice | found before the next call |
| send a list that is malformed, too long or endless | `tool_check_failed`; no tool is called |
| approve with the agent's key, or edit the pin file | `tool_pin_invalid`; the signature is checked each time |
| **poison a tool before the first pin** | **not found.** The person sees the text once, when pinning |
| **keep the definition and change the behaviour** | **not found** |
| **put instructions in a tool result, an error or the server's `instructions`** | **not checked** |

## Mapping to AP2 (Agent Payments Protocol)

AP2 records what a user allowed in signed mandates. This repo uses the names of AP2 v0.2.
An *open* mandate sets limits for later purchases. A *closed* mandate authorises one
exact purchase. Version 0.1 called these the Intent Mandate and the Cart Mandate, and older
articles still use those names.

| AP2 v0.2 | Closest part here | Main difference |
|---|---|---|
| open Payment Mandate (`mandate.payment.open.1`) | the mandate in `guard/mandate.py` | plain JWS, not SD-JWT. Five AP2 constraints and two of our own |
| closed Payment Mandate (`mandate.payment.1`) | the approval a person signs over one cart, and the receipt | our own formats. Below the threshold the user signs nothing for the single payment |
| Checkout Mandates | `create_cart` freezes the lines and returns `items_hash` | no merchant signature, and no `payment.reference` from the payment to the checkout |

There is no payment network, credential provider or settlement. Decision 7 in
[`DECISIONS.md`](./DECISIONS.md) lists the differences in the limits themselves.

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
- Tool pins are checked by the client. An agent that can open its own connection, or write to
  the pin file, is not held by them. An older pin that the user signed can be put back.
- The client logs drift with the server's key, because both run on one host here. A hostile
  server with that key could rewrite those lines.
- An approval is only as good as the reading. A person can still be persuaded by an
  honest-looking cart, and `approvals approve --yes` skips the question.
- Without `period_seconds`, the approval threshold looks at one payment at a time. Several
  payments below it need no person, and only the total budget limits them. With a period, the
  agent can still spend up to the threshold in each period without a person.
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
