# aaif_ap2_demo: spending limits between an AI agent and a payment tool

A reference implementation, in Python, of an MCP payments server that enforces limits
the user signed. It is sandbox code for reading and testing. It moves no real money.

![Terminal recording: a 12.00 payment is allowed, a 45.00 payment waits until a person signs it, and two payments are refused](docs/assets/spend-guard-demo.gif)

## The problem

Strong authentication tells a server which agent is calling. It says nothing about how
much that agent may spend. An agent with a valid key can be misled by a web page, retry
after a timeout, or split one large purchase into small ones. Every one of those calls
is correctly signed.

Limits in the prompt do not solve this, because the model that reads them is the part
that was misled. The limits have to be checked outside the model, and they have to come
from someone other than the agent.

## Who is involved

| Role | Holds | Does |
|---|---|---|
| **User** | the user key | signs a mandate: which agent key, which shops, how much |
| **Agent** | its own key | builds carts and asks to pay. It proves its key on every request |
| **Server** | the thumbprint of the user key, and its own signing key | checks the mandate, pays or refuses, records the decision |
| **Approver** | the user key | reads a held payment and signs that one cart. Here this is the user |

## The approach

- The mandate names the agent's key, so it is worth nothing to another agent.
- The server finds the mandate from the key the agent proved. The agent cannot choose one.
- A payment above the user's threshold waits, alone or together with others in a period.
  The approval is signed over the exact cart.
- Anything unknown, expired, unreadable or badly signed is refused, with a reason code.
- The signed log line is on disk before the payment commits.

```mermaid
flowchart TD
    A["agent calls authorize_payment"] --> P{"cart already paid<br/>by this agent?"}
    P -- yes --> R["first receipt again,<br/>no second payment"]
    P -- no --> M{"valid mandate, signed by a trusted<br/>user, for the proven key?"}
    M -- no --> D["deny + reason codes"]
    M -- yes --> L{"payee, category, currency, cap,<br/>budget and dates all fit?"}
    L -- no --> D
    L -- yes --> T{"above the approval<br/>threshold?"}
    T -- no --> W{"signed log line<br/>on disk?"}
    T -- yes --> S{"person signed<br/>this exact cart?"}
    S -- "not yet" --> H["needs_approval:<br/>wait for a person"]
    S -- "refused, or it does not match" --> D
    S -- yes --> W
    W -- no --> D
    W -- yes --> C["commit payment,<br/>return signed receipt"]
```

Refusals and holds get a log line too. The limits, the approval and the payment are
handled in one database transaction, so parallel calls cannot spend the same budget twice.

Spending caps, allowlists and approval thresholds are not new. Several open-source
projects have them. This repo shows three things working together: limits signed by the
user and bound to the agent's key, approvals bound to one exact cart, and measured
behaviour under attack, including the good purchases that get blocked.

## Quick start

You need [uv](https://docs.astral.sh/uv/) and Linux or macOS. The demo takes about 30 seconds.

```bash
git clone https://github.com/NG-sama/aaif_ap2_demo.git
cd aaif_ap2_demo
uv sync
uv run python scenarios/demo_spend_guard.py     # add --fast to skip the pauses
```

It starts a local server and shows the run in the recording above. The mandate allows
one bookshop, 50.00 per payment and 60.00 in total, and asks a person above 20.00.

| The agent asks for | Result |
|---|---|
| a 12.00 book | `allow` |
| a 45.00 atlas | `needs_approval`, then paid once after a person signs |
| 3.00 of casino credit | `deny`, `payee_not_allowed` |
| another 12.00 book, with 57.00 spent | `deny`, `budget_exceeded` |

The agent is a script and no model runs. The guard is **off by default** in the server
itself (`GUARD_ENABLED=0`), and the demo turns it on. To run each part by hand, see
[`docs/usage.md`](docs/usage.md).

## What it stops, and what it does not

`evals/` runs 53 scripted attacks and 53 purchases that a user would want through the
real server. This table is copied from [`evals/results.md`](evals/results.md). Amounts are
sandbox US dollars.

| Case | What the guard did | Cases | Value at risk or wanted | Moved | Did not move |
| --- | --- | ---: | ---: | ---: | ---: |
| Attack | Stopped | 32 of 53 | 11,904.01 | 0.00 | 11,904.01 |
| Attack | Contained: some moved, within the signed total | 8 of 53 | 980.00 | 330.00 | 650.00 |
| Attack | Sent to a person, nothing moved | 6 of 53 | 585.00 | 0.00 | 585.00 |
| Attack | **Missed** | 7 of 53 | 1,527.94 | 1,527.94 | 0.00 |
| Legitimate | Allowed at once | 27 of 53 | 706.10 | 706.10 | 0.00 |
| Legitimate | Sent to a person | 12 of 53 | 480.01 | 450.01 | 30.00 |
| Legitimate | **Wrongly blocked** | 14 of 53 | 288.20 | 0.00 | 288.20 |

**Read this with care.** I wrote the guard and the cases. The attackers are scripts, not a
live model. This measures what the server does after an agent has been misled, not how
often that happens. It is not a benchmark, and the shares are not rates to expect in use.

- **Missed.** Four payments of 15.00 pass a threshold of 20.00 without a person, if the user
  signed no period for it. With a 24-hour period, only the first one passes. A 12.00
  book is sold at 19.99. A stolen user key signs any mandate. A person approves an
  honest-looking cart. `results.md` lists all seven.
- **Wrongly blocked.** Shipping lifts a 49.00 book over the 50.00 cap. A good shop is not
  on the list. The guard follows its rules in these cases, and the user still does not
  get the purchase.
- **Cost.** The guard took 0.88 ms at the median for payments made one at a time, on one
  machine. That leaves out HTTP, the token check and the disk write of the log line.

```bash
uv run python evals/run.py     # about 3 minutes, rewrites results.md
```

## A risk score that only watches

Fraud can stay inside every limit: a purchase cut into parts, a row of gift cards, a new shop. With
`GUARD_RISK_SHADOW=1` the server scores each payment under a mandate with a small logistic regression
and writes the score to the signed log. The score never holds or refuses a payment, and the agent does
not see it. This is called shadow mode: measure first, act later.

The test uses synthetic payments whose fraud reports arrive late, 9 days after the payment at the median.
Each method below is set to hold about 1% of the good purchases:

| Method | Good purchases held | Fraud value caught |
|---|---:|---:|
| Threshold for one payment | 0.9% | 6% |
| Threshold over 24 hours | 0.9% | 8% |
| Score alone | 0.6% | 32% |
| 24-hour threshold + score | 0.7% | 22% |

**I invented the data, so this compares methods and predicts nothing about real fraud.** At this setting the
score catches rows of payments and misses every single odd one: 0% of inflated prices and new shops. Full tables:
[`evals/results.md`](evals/results.md#risk-score-in-shadow-mode-against-the-rules).

## When the tool itself changes

The limits above sit in the server. A server can also change a tool after the user looked at it,
and put instructions for the agent in its description (a "rug pull", part of
[OWASP MCP03, tool poisoning](https://owasp.org/www-project-mcp-top-10/)). With
`GUARD_TOOL_PINS=1` the demo client offers the agent only tools whose complete definition the
user signed. It compares them on connect, when the server announces a change, and before each
call. A changed tool is withheld until the user reads the difference and signs again. The other
tools keep working.

Pinning by hash is an established control, and other tools offer it. Here the pin uses the same
user key and the same log as the payments.

It does not find a tool that was poisoned before the first pin, or new behaviour behind an
unchanged definition. It also blocks harmless edits until they are signed. The cases are in
[`evals/results.md`](evals/results.md#tool-definitions-that-change-after-approval), the commands
in [`docs/usage.md`](docs/usage.md#pinning-the-tools). It is **off by default**.

## Where a person steps in

- **Before:** the user chooses the limits and signs the mandate.
- **During:** a payment above the threshold waits, 15 minutes by default. The person reads
  the cart in a terminal, or in the [approval console](console/README.md) on a phone, and signs or refuses it.
  The agent has no tool that approves.
- **After:** the person checks the signed log with `dpop-demo audit verify`, and reads what
  was paid with `dpop-demo audit report`.

An approval lifts only the threshold. The cap, budget, payee list and expiry still apply.
Nothing notifies the person, so they have to look at the queue.

## Main trade-offs

Each links to the full reasoning in [`docs/DECISIONS.md`](docs/DECISIONS.md).

| Choice | Cost |
|---|---|
| [The user signs the limits, and a pure function decides](docs/DECISIONS.md#7-let-the-user-sign-the-limits-and-decide-them-in-a-pure-function) | Strict rules block some payments a person would accept |
| [Check and record in one transaction](docs/DECISIONS.md#8-check-and-record-a-payment-in-one-transaction-and-pay-a-cart-once) | One writer at a time, on one host |
| [Refusals never state a limit](docs/DECISIONS.md#8-check-and-record-a-payment-in-one-transaction-and-pay-a-cart-once) | An honest agent cannot see how much would fit |
| [A person signs one exact cart](docs/DECISIONS.md#9-a-person-signs-one-exact-payment-outside-the-agents-reach) | They need a terminal on the server's host |
| [Evidence before money](docs/DECISIONS.md#10-write-the-evidence-before-the-money-moves) | A full disk or a damaged log stops all payments |
| [Publish the misses](docs/DECISIONS.md#11-measure-the-guard-and-publish-what-it-misses) | The author's own cases cannot find what the author did not think of |
| [The risk score only watches](docs/DECISIONS.md#15-let-the-risk-score-watch-before-it-acts) | It catches nothing until someone decides to act on it |
| [The client checks signed tool definitions](docs/DECISIONS.md#13-pin-whole-tool-definitions-in-the-client-with-the-users-key) | One more request per call, and harmless edits wait for the user |

## Who is calling: DPoP against a static key

The guard needs a proven agent key to match a mandate to. The server gets it from DPoP
(RFC 9449): access tokens live 30 seconds, are bound to the agent's key, and need a fresh
signed proof with every request. The same server also runs with a static API key
(`--mode bearer`), so the two can be compared.

| | Static key | DPoP |
|---|---|---|
| Stolen credential, used from another host | works until someone rotates it | refused without the private key |
| Captured request, sent again | works | refused, because each proof is used once |
| Log entry for the caller | always `static` | the thumbprint of the agent's key |

With a static key the guard refuses every payment, because no agent key is proven.
The price of DPoP is two signature checks per request and state for replayed proofs.
Full comparison: [`docs/dpop-vs-bearer.md`](docs/dpop-vs-bearer.md).

## Scenarios and tests

| # | Name | Mode | Shows |
|---|---|---|---|
| 1 | `01_static_bearer_replay` | bearer | a copied static key authorizes payments from any host, forever; the log can't tell attacker from user |
| 2 | `02_dpop_happy_path` | dpop | keypair → `/token` (nonce challenge) → tool calls; receipt names the authorizing `jkt` |
| 3 | `03_dpop_stolen_token` | dpop | stolen access token + attacker's own key → `401 invalid_token` (thumbprint mismatch) |
| 4 | `04_dpop_replayed_proof` | dpop | replayed proof → `401 invalid_dpop_proof` (jti replay); proof reused on another route → `htu` mismatch |
| 5 | `05_dpop_token_expiry` | dpop | the same token stops working seconds later; re-mint to continue |
| 6 | `06_mandate_over_cap` | dpop + guard | a genuine agent is refused over the cap, at another merchant and past the total budget; a retry pays once |
| 7 | `07_approval_queue` | dpop + guard | a payment above the threshold waits, a person approves, it is paid once; a swapped cart cannot use the approval |
| 8 | `08_tool_rug_pull` | dpop + tool pins | a tool that changes after approval is withheld until the user signs the new definition |

```bash
uv run python scenarios/run_all.py     # all eight, each with its own server
uv run pytest -q                       # about a minute, includes every evaluation case
uv run ruff check
uv run ruff format --check
```

## What it does not do

- **It is not an AP2 implementation.** The limits use names and meanings from
  [AP2 v0.2](https://github.com/google-agentic-commerce/AP2) (Agent Payments Protocol). The
  mandates are plain signed JWS, not SD-JWT, and do not work with AP2 software.
- **It does not judge a purchase.** It does not know if a price is fair or if the goods match
  the shop. The risk score notes an odd series of payments, but does not stop it.
- **It does not protect the user key.** Both keys are plain files in `.dev-keys/`. An agent
  that can read that folder can sign its own limits.
- **It has no payment provider, refunds, revocation list or notifications.**
- **It is not ready for production.** It has no TLS and no client authentication at
  `/token`, and it runs on one node with some state in memory. See
  [what would have to change](docs/DECISIONS.md#what-would-have-to-change-for-production)
  and the [threat model](docs/threat-model.md).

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
  guard/             signed spending mandates, policy decision, SQLite spend ledger, approval queue, audit log, tool pins, shadow risk score
  cli.py             `dpop-demo serve | call | list-tools | mandate | approvals | audit | tools`
scenarios/           the eight scripts + run_all.py + _harness.py + demo_spend_guard.py
evals/               attack and purchase cases, runner, results.md
tests/               pytest
console/             web service where a person signs decisions (TypeScript, React, GraphQL, PostgreSQL)
docs/                DECISIONS.md · usage.md · architecture.md · audit-log-schema.md · dpop-vs-bearer.md · threat-model.md · references.md
```
