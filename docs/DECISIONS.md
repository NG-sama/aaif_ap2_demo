# Design decisions

Why this prototype is built the way it is, and what each choice cost. For how it
works, see [`architecture.md`](./architecture.md). For what it defends against,
see [`threat-model.md`](./threat-model.md).

The question I wanted to answer: what does proof-of-possession (DPoP, RFC 9449)
change when an agent calls a tool that matters, compared with a static API key?
Decisions 1 to 6 date from the first version, August 2026. Decisions 7 to
16 are about the spend guard, December 2026.

## 1. Use payments as the domain

**Decision.** The toy MCP server exposes payment tools, loosely modelled on
Google's Agent Payments Protocol (AP2). `authorize_payment` returns a signed
receipt that names the key behind the request.

**Why.** Proof-of-possession is hard to care about when the protected call is
harmless. Moving money makes the question concrete: who authorized this, and can
you prove it afterwards?

**Trade-off.** The AP2 mapping is an analogy, not an implementation. There is no
settlement, and this version had one key for user and agent. Decision 7 separates them.

## 2. One server, two auth modes

**Decision.** `DPOP_MODE` switches the same app between a static bearer key and
DPoP. The tools do not change.

**Why.** It is a controlled comparison. When a stolen credential works in one
mode and fails in the other, the auth model is the only difference.

**Trade-off.** The server carries an insecure mode on purpose, which is one more
reason not to reuse this code as a library.

## 3. Enforce auth in ASGI middleware, not in the tools

**Decision.** `DpopAuthMiddleware` guards `/mcp`, resolves the caller, and passes
the result to the tools in an `x-mcp-principal` header.

**Why.** Both modes share one request path, and there is one place to review. A
DPoP proof covers the HTTP method and URL, so the HTTP layer is where it can be
checked. Tools only decide whether the caller has the right scope.

**Trade-off.** The tools trust that header completely. This is safe only because
the middleware drops any client-supplied copy and runs in the same process.
Splitting the two apart would need a signed or otherwise authenticated hand-off.

## 4. Use the real MCP SDK

**Decision.** Build on the official `mcp` 2.x Python SDK over Streamable HTTP
rather than a hand-rolled JSON-RPC toy.

**Why.** Fidelity. Each MCP message is its own HTTP POST, so every call needs a
fresh proof. A simplified transport could have hidden that cost.

**Trade-off.** SDK churn. Version 2.x renamed `FastMCP` to `MCPServer`, moved to
`httpx2` and changed the client transport signature, which cost time up front.
`uv.lock` pins the version that works.

## 5. Write the token crypto by hand, on `cryptography`

**Decision.** JWS signing, JWK encoding and the RFC 7638 thumbprint are written
out in `crypto.py`. The ECDSA and hashing primitives come from established
libraries. I did not use PyJWT.

**Why.** The aim is to understand the mechanism, so every byte on the wire should
be readable in the repo. A JWT library would hide the part I wanted to see.

**Trade-off.** I own the edge cases a maintained library would handle. To limit
that, the code supports ES256 only and tests the thumbprint against the known
answer in RFC 9449. In production I would use a maintained library.

## 6. Implement the full proof check, but keep state in memory

**Decision.** Implement key binding, method and URL binding, token hash, replay
detection and the server nonce challenge. Tokens last 30 seconds by default. The
replay cache and nonce store live in the server process.

**Why.** Each check stops a different attack, and the scenarios show the main
ones failing separately. In-process state keeps the demo to one command with no
services to run.

**Trade-off.** Every DPoP request costs two signature checks and a cache lookup,
against one string comparison for the static key. In-memory state also limits
this to one node: with several, a proof used on one could be replayed on another.

## 7. Let the user sign the limits, and decide them in a pure function

**Decision.** A mandate is a JWS signed by the user's key. It names the agent's
key thumbprint and a list of limits. `guard/mandate.py` verifies it and
`guard/policy.py` decides one payment from the mandate, the request, earlier
spending and the time. Decision 8 covers how the server enforces it.

**Why.** The agent can be talked into anything, so its limits must come from a key
it does not hold. A mandate signed by the agent's own key is refused even if that
key was put in the trusted set by mistake. A decision with no storage or clock can
be tested as a table, including the exact boundary of each limit.

Names and meanings follow the open Payment Mandate in
[AP2 v0.2](https://github.com/google-agentic-commerce/AP2/blob/main/docs/ap2/payment_mandate.md)
for five constraints: `payment.amount_range`, `payment.budget`,
`payment.agent_recurrence`, `payment.allowed_payees` and `payment.execution_date`.
Two are ours, because AP2 does not define them: `x-aaif-demo.approval_threshold`
and `x-aaif-demo.blocked_categories`.

**Trade-off.** This is not an AP2 implementation, and its mandates do not
interoperate with one:

- It signs a plain JWS, not an SD-JWT, and `cnf` holds a thumbprint, not a JWK.
- AP2 requires a `payment.reference` to a checkout mandate. This has none.
- Budgets are integer minor units, like `payment.amount_range`. AP2's schema
  allows any number, and its Python SDK reads the budget as major units. The same
  number means 100 times less here.

It is also strict, which will block some payments a person would accept:

- Unknown constraints, unknown fields and unenforced claims all deny.
- A cap per payment is always required, and a budget too if the mandate is
  reusable. AP2's SDK asks for both only on reusable mandates.
- Without `payment.agent_recurrence`, a mandate pays once.
- `DAILY` means a full 24 hours since the last payment, following the AP2 text
  ("sufficiently separated in time"). AP2's SDK has a helper based on calendar
  periods, which would allow a payment at 23:59 and another at 00:01.

## 8. Check and record a payment in one transaction, and pay a cart once

**Decision.** `authorize_payment` finds the mandate by the key the caller proved,
then decides and records the payment inside one SQLite `BEGIN IMMEDIATE`
transaction. The cart id is the primary key of a payment, so a retry returns the
first receipt. Payee name and category come from a merchant catalog on the server.
`GUARD_ENABLED` turns mandate checks on. The default is off.

**Why.**

- Two calls that both read "80 left" can both spend it. Taking the write lock
  before the read closes that gap, across threads and processes.
- Before this, repeating a call moved the money again. An agent retries after a
  timeout, so a retry has to be safe.
- The agent never names a mandate or describes a merchant. Either would let it
  choose the rules it is judged by.
- Off by default keeps the comparison between bearer and DPoP about auth only.
- In bearer mode every caller is `static`. No key is proven, so no mandate can be
  matched, and the guard refuses payment there.

**What the agent is told.** An outcome, reason codes and a fixed message, with no
limit, total or remaining amount. If anything else refuses the cart, the amount
reasons are left out, so a cart at a blocked merchant cannot test amounts for free.
A user who wants the agent to know its limits can tell it.

**Trade-off.**

- One writer at a time is a bottleneck, and SQLite on one disk means one host.
- A refused agent cannot see how much would fit, so it may try again or ask. Codes
  still tell "too much" from "fine", so many tries can narrow a limit down.
- One mandate file per agent key. A new mandate replaces the old one and starts a
  new budget.
- Carts are still in memory. After a restart an unpaid cart is gone, but a paid one
  still returns its receipt.
- Prices with fractions of a cent are now refused. They used to be rounded.

## 9. A person signs one exact payment, outside the agent's reach

**Decision.** A payment above the threshold opens a request in the ledger's SQLite
file. A person reads it with `dpop-demo approvals show` and approves it with the key
that signed the mandate. The approval is a signed statement over the cart id, items
hash, amount, currency, payee, agent key and mandate id. It has a deadline and works
once.

**Why.**

- "Approved" as a flag in a database trusts everyone who can write to it. The server
  checks the signature again when it pays, so the flag alone buys nothing.
- Signing the exact facts stops a harmless cart from being approved and a different
  one paid.
- `policy.evaluate` runs again at payment, and the approval is read only if the one
  objection left is the threshold. Budget, cap, payee and expiry still deny.
- Using the approval and recording the payment are one transaction. A crash cannot
  leave a used approval without a payment, or a payment with a reusable approval.
- The MCP server has no approve tool or route. An agent that is talked into approving
  has nothing to call.
- The agent writes the cart lines, and the person reads them. They are printed as
  quoted ASCII, one shortened run per line, with the signed facts last.

**Trade-off.**

- The person needs a terminal on the server's host, with access to the ledger file.
  Nothing notifies them. A webhook was left out to keep this small.
- Names outside ASCII show as `\u` escapes. That is hard to read in many languages,
  but it also stops look-alike letters and reversed text.
- One deadline, 15 minutes by default, covers both approving and paying. A late
  approval leaves the agent little time.
- `deny` is not signed. Someone who can write to the ledger can block a payment, but
  cannot cause one.
- Carts are in memory, so a restart loses an approved cart that is not paid yet.
- The statement is our own format, not an AP2 closed Payment Mandate.

## 10. Write the evidence before the money moves

**Decision.** Every decision is one line in a file. The server signs each line, and
each holds the hash of the line before. For a payment the order is: decide, insert the
payment, write the line and wait for the disk, then commit. If the line fails, the
payment rolls back and the agent gets `audit_unavailable`.

**Why.**

- The log and the ledger are two files, so a crash can always fall between them. The
  order picks which error is possible. This way there can be a line without a payment.
  The other way there could be a payment without evidence.
- An `allow` line therefore means "allowed", and the ledger says what was paid. The
  receipt holds the `decision_id`, so `audit verify` compares the two in both directions.
- The signature stops a rewritten line. The hash and number show a removed, moved or
  added one.
- Writers take a lock on the file, which orders threads and processes. A payment always
  takes the ledger's lock first and the log's second, so two payments cannot block each
  other for ever.
- A crash can leave half a line. The next writer removes it and notes its length. It
  refuses to continue after a complete line that is wrong, because good lines after a
  bad one would hide the damage.
- Lines hold a digest of the arguments, not the text. An agent could otherwise put
  private data, or instructions for the next reader, into the log.

**Trade-off.**

- **A cut at the end is not visible in the file.** `audit head` gives a signed number
  and hash to keep elsewhere. Nothing here sends it anywhere.
- One damaged line or a full disk stops all payments until a person looks. I chose that
  over paying without evidence.
- A table in the ledger's database would remove the crash gap, because both writes would
  be one transaction. A separate file can be copied, shipped and checked without the
  ledger. It also does not vanish when the ledger is deleted.
- Each line waits for the disk while the ledger is locked. In 300 writes on my machine
  that took 2.9 ms at the median and 3.4 ms at p95.
- File locks use `fcntl`, so the `dpop-demo` command now needs Linux or macOS, and a local disk.
- No rotation. A new server key needs a new file.

## 11. Measure the guard, and publish what it misses

**Decision.** `evals/` runs scripted attacks and wanted purchases through the real
server app. `pytest` compares every case with its recorded verdict, money moved and
reason codes. `results.md` is written by the runner, and a test fails if it is out of date.

**Why.**

- A guard that refuses everything stops every attack. So half of the cases are purchases
  the user wants, several of them close to a limit.
- Cases are judged by the money that moved, not by the refusal text. A server fault is an
  error, so a broken server cannot look like a strong guard.
- Every attack also runs with the guard off. That shows the attack is real. Double payment
  and negative prices are the exceptions, because the server refuses them in both modes.
- Seven attacks get through, and stay in the set. One is easy to overlook: without a period
  (decision 14), four payments of 15.00 pass a threshold of 20.00 without a person. Only the
  budget limits that.
- No model is involved, so a result can be repeated and needs no API key. What a model
  can be talked into is a different question.

**Trade-off.**

- I wrote the guard, the attacks and the purchases. The set shows known behaviour and
  catches regressions. It cannot find what I did not think of.
- The amounts are invented, so the threshold table shows a shape and not a best value.
- The threshold sweep and the latency are not checked in CI. The sweep takes about two
  minutes, and times differ between machines.
- `pytest` takes about 45 seconds longer.

## 12. Lead with the spend guard, and show it in a demo that checks itself

**Decision.** The README explains the guard first and the DPoP comparison second.
`scenarios/demo_spend_guard.py` shows one payment allowed, one held and two refused, and
the recording in the README is that script. Commands and settings moved to
[`usage.md`](./usage.md).

**Why.**

- Decisions 1 to 6 answer who is calling. The guard builds on that answer, so a reader
  needs the problem it solves before the mechanism.
- A demo can go on looking right after the code changes. This one compares each outcome,
  reason and balance with the expected one, and exits with 1 if any differs.
- The evaluation table in the README is a copy. A test fails if a row differs from
  `evals/results.md`.

**Trade-off.**

- The script starts the guard for you, but the server's default stays off (decision 8).
  A reader who only runs `serve` gets no limits.
- The recording is a file of about 0.7 MB that nobody checks. It has to be made again when
  the output changes.
- The agent in the demo is a script, so it does not show a model being misled.

## 13. Pin whole tool definitions in the client, with the user's key

**Decision.** The user signs a fingerprint of each tool definition. The client compares
`tools/list` with those pins on connect, on `tools/list_changed` and before every call. A tool
that is new, changed, listed twice or badly signed is not shown to the agent and not called.
`GUARD_TOOL_PINS` turns this on. The default is off.

**Why.**

- Pinning by hash is an established control, and projects such as Pipelock and mcp-scan work
  on the same threat. What this adds is the link to the rest of the guard: the user key that
  signs mandates signs the pins, and drift is a line in the same log.
- The check is in the client, because the server is the party that is not trusted here.
- The fingerprint covers every field as sent, also fields that the MCP SDK drops. Instructions
  can hide in a schema or an annotation as well as in the description. Keys are sorted, because
  their order has no meaning. Text is not normalised, because look-alike text is an attack.
- Every changed tool is blocked, not only those that pay. The hint that a tool is read-only
  comes from the server, and a harmless tool's description can steer a payment too.
- The client saves the definition that the agent met, and the user signs that one. A server
  could show something else to a person who asks later.
- The difference is printed as escaped ASCII, and unusual characters are listed by name.

**Trade-off.**

- **The first pin is trust on first use.** A tool that is already poisoned is pinned as it is,
  unless the person notices it in the text.
- A definition is a claim. New behaviour behind the same definition is not found, and a server
  can answer `tools/list` honestly and then act differently. Tool results and the server's
  `instructions` text are not checked.
- A better sentence and an attack look the same. Each harmless edit waits for the user.
- One more `tools/list` request before every call.
- The client writes to the server's log with the server's key. That works here because both run
  on one host. With a server you do not trust, the client needs its own log and key.
- Pins do not expire. Someone who can write to the pin file can put back an older signed pin.

## 14. Let the threshold cover a period, and count only what nobody saw

**Decision.** The user can sign `period_seconds` with the approval threshold. A payment then
waits if it is above the threshold together with the payments that no person approved in that
period. The period ends exactly that many seconds before the payment, and 31 days is the most.
Without the field, the threshold looks at one payment, as before.

**Why.**

- A purchase cut into parts passed the threshold without a person (decision 11). The budget
  stops it only at the total.
- An approved payment does not count. A person looked at it already, and one approved atlas
  should not send every small book of that day to them.
- A sliding period has no edge. With calendar days, an agent could spend the threshold at 23:59
  and again at 00:01.
- The sum is read in the transaction that records the payment, so parallel parts cannot pass.
- A cart that a person denied stays denied. Otherwise the agent could wait until the period has
  passed and pay it without a new question.

**Trade-off.**

- The first part still goes through. A split purchase is limited to the threshold per period,
  not stopped.
- Good purchases wait too: two books of 12.00 on one day now need a person at a threshold of
  20.00. `evals/results.md` has that case.
- The denial covers one cart. The agent can put the same goods in a new cart, and pays it if it
  fits the threshold by then.
- A new mandate starts a new period, as it starts a new budget.
- It is optional, so that mandates signed before this change keep their meaning. A user who does
  not know the flag gets the weaker rule.

## 15. Let the risk score watch before it acts

**Decision.** `guard/risk.py` scores each payment under a mandate and the score goes to the audit log
only. It is a logistic regression over nine facts from the ledger and the mandate, such as spending in
the last day and whether the payee is new. `GUARD_RISK_SHADOW` turns it on. The default is off.

**Why.**

- The user signed the limits. A model that refuses payments would add a rule that nobody signed, so it
  first has to show what it would have done.
- The score is computed after the decision, in the same transaction. If it fails, the log line says
  `null` and the payment goes on. Tests break it on purpose.
- Logistic regression needs nine numbers and a sum at payment time, so the server gets no new
  dependency. scikit-learn is only a development tool for training.
- Training and server share one feature function, so they cannot compute a fact in two ways.
- Reports arrive late, so training may only read reports that had arrived by a set day. A test erases
  everything else and gets the same model.
- Methods are compared at the same share of good purchases held. Without that, the stricter one always
  looks better.

**What I found, on invented data.**

- At about 1% of good purchases held, the score catches 32% of the fraud value and the 24-hour rule 8%.
- On top of the thresholds as signed, the score adds 0.5 points of good purchases held. Fraud value caught
  goes from 21% to 57% for the one-payment threshold, and from 75% to 85% for the 24-hour one.
- Sharing one small budget between rule and score is worse than the score alone: 22% against 32%.
- At 1%, the score finds no inflated price and no single payment to a new shop. It finds rows of payments.
- I expected that training on recent days, where most fraud is not reported yet, would do clear harm. It
  did not: 33% against 32% of the value. Unreported fraud was too rare to change the order of the scores.

**Trade-off.**

- I wrote the fraud and the detector. The result compares methods and says nothing about real payments.
- In the test every payment goes through. If the score held payments, later ones would look different.
- The history is that of one agent key. A new key starts with none.
- The model file is not signed. Someone who can change it can change the scores, but no decision.

## 16. Accept decisions that another device signed

**Decision.** `approvals submit` takes a signed statement that approves or denies one request, and
`mandate install` takes a signed mandate. Both check the signature here and need no private key here.
The statement is the same JWS that `approvals approve` makes: `typ` `aaif-demo-approval+jwt`, ES256, the
public key in the header, and the facts of decision 9 with `jti`, `iss`, `decision`, `iat` and `exp`.

**Why.**

- With the user key in a file on the server's host, whoever reads that folder is the user. A key that a
  phone or browser holds, and does not export, takes that file away.
- Whoever carries a statement cannot change it, so a web console can carry it without being trusted.
- A signed denial is worth keeping: it shows who refused.
- The test vectors come from WebCrypto, the signing interface in browsers. Two implementations that
  agree show more than one that agrees with itself.

**Trade-off.**

- `mandate install` needs `--trust`, so the user has to compare the device's thumbprint once by eye.
- A person with access to the ledger file can still deny without a signature (`approvals deny`).
- The file key still works. It stays for the demo scripts.

## 17. The approval console relays, and cannot approve

**Decision.** `console/` is a web service with its own database. A guard reports the payments that it
holds. The person's device signs a decision. The console checks the statement, keeps it, and hands it
back when the guard asks. The guard then checks it again, by decision 16. The console has no key.

**Why.**

- A web service that can approve payments is a better target than the agent. This one can lose, delay or
  hide a decision. It cannot make one.
- A guard connects with a token that can only report. It cannot read the queue or decide, so an agent that
  steals the token gains no approval. The MCP server gets no route to approve anything.
- A guard only calls out. It needs no open port, and it can sit behind a home router.
- The device key is also the login: the device signs a random text that works once, for two minutes, on
  this site. There are no passwords, and the console stores only hashes of session and guard tokens.
- The page checks the hash of the cart lines before it lets anyone sign. It shows hidden characters, such as
  the ones that reverse the direction of text, because an agent can write to the person through the cart.
- An owner sees only rows under their own key thumbprint, and every query for requests names the owner.

**Trade-off.**

- The console also serves the page that signs. Whoever controls the host can change that page and show one
  cart while the device signs another. A browser key that cannot be exported does not stop this. A native
  app or an extension would.
- The shop's name and the reasons are not signed. The page says so.
- GraphQL is more than two screens need. I chose it to have one typed schema for the page and the guard.
- The console sees every held cart of its users, and the shop names. Run your own if that matters.
- The guard asks every three seconds. That is simple, and a decision arrives a little late.
- Challenges use a secret that lives in memory. A restart or a second server makes open ones fail, and the
  person has to try again.

## What would have to change for production

- Give the client its own audit log and key, so that a server cannot rewrite the record of its own drift.
- Send signed heads of the audit log to a store that the server cannot change.
- Train the risk score on real, reviewed outcomes before it may hold a payment.
- Require a period on every approval threshold. Today the user can leave it out (decision 14).
- Move the replay cache and nonces to a store shared by all nodes.
- Authenticate clients at `/token`. Today any key holder can request any scope.
- Add TLS, and keep private keys out of plain files on disk.
- Turn the guard on by default, and keep the user key where the agent cannot read it. In this demo both keys are files in `.dev-keys/`.
