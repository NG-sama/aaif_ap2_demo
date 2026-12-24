# Design decisions

Why this prototype is built the way it is, and what each choice cost. For how it
works, see [`architecture.md`](./architecture.md). For what it defends against,
see [`threat-model.md`](./threat-model.md).

The question I wanted to answer: what does proof-of-possession (DPoP, RFC 9449)
change when an agent calls a tool that matters, compared with a static API key?
Decisions 1 to 6 date from the first version, August 2026.

## 1. Use payments as the domain

**Decision.** The toy MCP server exposes payment tools, loosely modelled on
Google's Agent Payments Protocol (AP2). `authorize_payment` returns a signed
receipt that names the key behind the request.

**Why.** Proof-of-possession is hard to care about when the protected call is
harmless. Moving money makes the question concrete: who authorized this, and can
you prove it afterwards?

**Trade-off.** The AP2 mapping is an analogy, not an implementation. There are no
separate user and agent keys, no delegation chain and no settlement.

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

## What would have to change for production

- Move the replay cache and nonces to a store shared by all nodes.
- Authenticate clients at `/token`. Today any key holder can request any scope.
- Add TLS, and keep private keys out of plain files on disk.
- Separate user and agent keys, with an explicit delegation step, to get closer
  to AP2's mandates.
