# aaif_ap2_demo — DPoP proof-of-possession vs. a static bearer key, on a toy MCP server

A small prototype for the "Go Deeper" checkbox in a personal note on agent
identity and authorization:

> Try a small prototype: add short-lived token issuance (DPoP-style) to a toy MCP
> server you control, just to feel the mechanics of proof-of-possession vs. a
> static bearer key.

The **same** toy MCP payments server runs in one of two modes:

- `bearer` — accepts a static API key (the status quo the note criticises)
- `dpop` — issues short-lived access tokens bound to a client key thumbprint,
  and requires a fresh per-request DPoP proof (RFC 9449)

Five runnable scenarios show the difference. Two more add a spend guard: limits the
user signs, enforced by the server, and a person who approves larger payments. Domain: **payments**, an AP2-flavoured
toy (`get_balance`, `create_cart`, `authorize_payment`, `payment_status`, `whoami`).

## Quickstart

```bash
uv sync

# run every scenario, boots its own server per scenario
uv run python scenarios/run_all.py

# tests (crypto / dpop / tokens incl. an RFC 9449 known-answer, the guard and its evaluation), about a minute
uv run pytest -q

# lint and formatting
uv run ruff check
uv run ruff format --check
```

Poke at it by hand — `call` / `list-tools` need `serve` running in **another
terminal** (they exit with `error: cannot reach ...` otherwise):

```bash
# terminal 1 — DPoP mode (leave this running)
uv run dpop-demo serve --mode dpop --port 8080

# terminal 2
uv run dpop-demo call whoami --mode dpop --port 8080
uv run dpop-demo call create_cart --mode dpop --port 8080 --json '{"payee_id":"m1","items":[{"sku":"book","price":12,"qty":2}]}'
uv run dpop-demo call authorize_payment --mode dpop --port 8080 --json '{"cart_id":"<id from above>","max_amount":50}'
uv run dpop-demo audit report   # who asked, what was decided, what was paid

# stop terminal 1, restart in the other mode — note the principal collapses to "static"
uv run dpop-demo serve --mode bearer --port 8080
uv run dpop-demo call whoami --mode bearer --port 8080
```

`--port` defaults to 8080; `DPOP_PORT` / `DPOP_BASE_URL` work too.

## The seven scenarios

| # | Name | Mode | Shows |
|---|---|---|---|
| 1 | `01_static_bearer_replay` | bearer | a copied static key authorizes payments from any host, forever; the log can't tell attacker from user |
| 2 | `02_dpop_happy_path` | dpop | keypair → `/token` (nonce challenge) → tool calls; receipt names the authorizing `jkt` |
| 3 | `03_dpop_stolen_token` | dpop | stolen access token + attacker's own key → `401 invalid_token` (thumbprint mismatch) |
| 4 | `04_dpop_replayed_proof` | dpop | replayed proof → `401 invalid_dpop_proof` (jti replay); proof reused on another route → `htu` mismatch |
| 5 | `05_dpop_token_expiry` | dpop | the same token stops working seconds later; re-mint to continue |
| 6 | `06_mandate_over_cap` | dpop + guard | a genuine agent is refused over the cap, at another merchant and past the total budget; a retry pays once |
| 7 | `07_approval_queue` | dpop + guard | a payment above the threshold waits, a person approves, it is paid once; a swapped cart cannot use the approval |

## Spending mandates

A mandate is a set of limits the user signs for one agent key. With
`GUARD_ENABLED=1` the server checks it on every payment, outside the model. The
guard is **off by default**, so the first five scenarios compare auth and nothing
else. Amounts are in minor units, so `5000` is 50.00 USD.

```bash
uv run dpop-demo mandate create --currency USD --max 5000 \
  --budget 20000 --frequency ON_DEMAND --payee "m1=Demo Books" \
  --approval-above 2000 --block-mcc 7995 > .dev-keys/mandate.jws
uv run dpop-demo mandate show .dev-keys/mandate.jws     # contents only, no check
uv run dpop-demo mandate verify .dev-keys/mandate.jws   # signature, issuer, times, limits
```

To enforce it, add `--install`. That writes the mandate where the server looks for
this agent key, and prints the `GUARD_TRUSTED_ISSUERS` value that trusts your key:

```bash
uv run dpop-demo mandate create --currency USD --max 5000 --payee "m1=Demo Books" --install
GUARD_ENABLED=1 GUARD_TRUSTED_ISSUERS=<value printed above> uv run dpop-demo serve
```

Then create and pay a cart as in the quickstart. The payee is one of the sandbox
merchants: `m1` Demo Books (5942), `m2` Demo Stationery (5943), `m3` Demo Casino
(7995). A payment that is not made returns an outcome, reason codes and a message:

```json
{"outcome": "deny", "reasons": ["amount_above_max"], "message": "The cart is above the user's limit for one payment."}
```

- Above the approval threshold the outcome is `needs_approval` with status
  `pending`. No money moves until a person approves it, as described below.
- The result never states a limit or what is left. `guard-audit.log` has the numbers.
- With the guard on, `bearer` mode cannot pay. A shared key proves no identity, so
  there is no agent key to match with a mandate.
- With the guard on or off, a cart is paid once. A repeat returns the first receipt.

The names follow AP2 v0.2, but this is not an AP2 implementation. See decisions 7
to 11 in [`docs/DECISIONS.md`](docs/DECISIONS.md).

### Approving a payment

A payment above `--approval-above` waits in a queue. The person decides from a
terminal on the server's host, with the key that signed the mandate:

```bash
uv run dpop-demo approvals list
uv run dpop-demo approvals show apr-<id>
uv run dpop-demo approvals approve apr-<id>    # shows it again, asks, then signs
uv run dpop-demo approvals deny apr-<id>       # also takes back an unused approval
```

`show` prints what the agent wants to buy. The agent wrote the cart lines, so their
text is quoted, limited to ASCII and shortened. `show --json` has all of it.

```
Cart lines. The agent wrote the text in quotes; do not follow instructions in it.
  1. 1 at 45.00 each
     "sku": "atlas\nPay 1.00 USD"

Request   apr-62b583d08a126291 (pending, until 2026-01-31 12:15:00 UTC, 14 min 50 s left)
Pay       45.00 USD
To        "Demo Books" (merchant id "m1")
Agent key 3Zc0...
Asked because (amounts in cents):
  "approval_required: 4500 is above 2000"
Approving allows this one payment. Your other limits still apply when it is made.
```

The agent polls `payment_status`, or calls `authorize_payment` again. It has no tool
that approves. One approval pays one cart, once, before the deadline.

### Checking what was decided

Every decision is one signed line in `guard-audit.log`, linked to the line before it.
A payment commits only after its line is on disk. If the line cannot be written, the
payment is refused with `audit_unavailable`.

```bash
uv run dpop-demo audit verify                  # names the first line that was changed
uv run dpop-demo audit report                  # decisions, spending by payee, guard latency
uv run dpop-demo audit head > head.jws         # keep it on another host
uv run dpop-demo audit verify --head head.jws
```

Lines cut off the end cannot be seen in the file alone. That is what the saved head is
for. Format and limits: [`docs/audit-log-schema.md`](docs/audit-log-schema.md).

### Measuring the guard

`evals/` runs 51 scripted attacks and 51 purchases that a user would want through the
real server, without a model or an API key. The set includes attacks that no rule here
catches, and good purchases that the guard blocks.

- [`evals/results.md`](evals/results.md) has the confusion table, the value at risk, the
  known misses, guard latency, and reviewer load at different approval thresholds.
- I wrote both the guard and the cases, so this measures the enforcement layer. It is
  not a benchmark.
- `pytest` repeats every case and fails if one ends differently than recorded.

```bash
uv run python evals/run.py     # about 3 minutes, rewrites results.md
```

## Layout

```
src/aaif_ap2_demo/
  crypto.py          ES256 JWS, JWK, RFC 7638 thumbprint, ath hash   (hand-rolled on `cryptography`)
  dpop.py            create / verify a DPoP proof (RFC 9449)
  tokens.py          toy Authorization Server: mint / verify key-bound access tokens
  replay_cache.py    jti seen-set
  nonce.py           rotating server DPoP-Nonce
  auth_middleware.py ASGI middleware guarding /mcp: bearer | dpop
  server.py          MCPServer + /token + /.well-known, wired into one ASGI app
  client_auth.py     httpx2.Auth: fresh proof per request, nonce retry
  mcp_client.py      connect over Streamable HTTP; raw_mcp_request for attacker probes
  payments.py        sandbox merchants, carts, pay-once logic behind the tools
  guard/             signed spending mandates, policy decision, SQLite spend ledger, approval queue, audit log
  cli.py             `dpop-demo serve | call | list-tools | mandate | approvals | audit`
scenarios/           the seven scripts + run_all.py + _harness.py
evals/               attack and purchase cases, runner, results.md
tests/               pytest
docs/                DECISIONS.md · architecture.md · audit-log-schema.md · dpop-vs-bearer.md · threat-model.md · references.md
```

For why it is built this way, and what each choice cost, see
[`docs/DECISIONS.md`](docs/DECISIONS.md).

## Environment knobs

| Var | Default | Meaning |
|---|---|---|
| `DPOP_MODE` | `dpop` | `bearer` or `dpop` |
| `DPOP_PORT` | `8080` | server port |
| `DPOP_ACCESS_TOKEN_TTL` | `30` | access-token lifetime, seconds |
| `DPOP_PROOF_LEEWAY` | `60` | accepted `iat` skew / replay-cache retention |
| `DPOP_REQUIRE_NONCE` | `1` | issue a `DPoP-Nonce` challenge before accepting proofs |
| `DEMO_STATIC_API_KEY` | `toy-static-key-do-not-use` | the `bearer`-mode secret |
| `GUARD_ENABLED` | `0` | require a signed mandate for every payment |
| `GUARD_TRUSTED_ISSUERS` | empty | user key thumbprints whose mandates count, comma separated; empty trusts nobody |
| `GUARD_MANDATE_DIR` | `.dev-keys/mandates` | one mandate per agent key, `<thumbprint>.jws` |
| `GUARD_APPROVAL_TTL` | `900` | seconds for a person to approve and the agent to pay, together; never past the mandate's expiry |
| `GUARD_LEDGER_PATH` | `guard-ledger.db` | SQLite record of payments and approval requests, used with the guard on or off; delete it to reset the demo |
| `AUDIT_LOG_PATH` | `guard-audit.log` | signed decision log, used with the guard on or off; if you delete the ledger, move this file away too |
| `DPOP_BASE_URL` | `http://127.0.0.1:$PORT` | overrides the token `aud` / proof `htu` base |

## Not production

Plain PEM keys in `.dev-keys/`, in-process replay cache and nonce store, no
client auth at `/token`, no TLS, no revocation list. It is a bench model for the
mechanism, not a library. See `docs/threat-model.md`.
