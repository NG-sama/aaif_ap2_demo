# References

## Specs implemented (in miniature) here

- **RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP).**
  <https://datatracker.ietf.org/doc/html/rfc9449>
  The whole point of the prototype. Section 4 (proof structure: `htm`, `htu`,
  `iat`, `jti`, `ath`, `nonce`), section 6 (`cnf.jkt` binding on the access
  token), section 8–9 (the `DPoP-Nonce` challenge), section 11 (replay).
  → `dpop.py`, `tokens.py`, `auth_middleware.py`, `nonce.py`.
- **RFC 7638 — JSON Web Key (JWK) Thumbprint.**
  <https://datatracker.ietf.org/doc/html/rfc7638>
  The canonical-JSON SHA-256 that produces `jkt`. → `crypto.jwk_thumbprint`.
  Known-answer test uses the EC key from RFC 9449 §6.1.
- **RFC 7515 — JSON Web Signature** and **RFC 7519 — JSON Web Token.**
  <https://datatracker.ietf.org/doc/html/rfc7515> ·
  <https://datatracker.ietf.org/doc/html/rfc7519>
  Compact serialization, ES256. → `crypto.jws_sign` / `crypto.jws_verify`.
- **RFC 9068 — JWT Profile for OAuth 2.0 Access Tokens.**
  <https://datatracker.ietf.org/doc/html/rfc9068>
  Shape of the access token (`iss`, `aud`, `exp`, `scope`, `cnf`, `typ:at+jwt`).
- **RFC 9700 — Best Current Practice for OAuth 2.0 Security.**
  <https://datatracker.ietf.org/doc/html/rfc9700>
  §2.2 covers sender-constraining tokens (DPoP / mTLS)
  and why bearer tokens are a standing liability.
- **RFC 9728 — OAuth 2.0 Protected Resource Metadata.**
  <https://datatracker.ietf.org/doc/html/rfc9728>
  The `/.well-known/oauth-protected-resource` document (minimal toy version).

## Audit log

- **RFC 7515, appendix F (detached content)** for the signature in each line, and
  **RFC 8785 (JSON Canonicalization Scheme)**, followed except for its non-ASCII rule.
  <https://datatracker.ietf.org/doc/html/rfc8785> → `guard/audit.py`.
- **OpenTelemetry semantic conventions for GenAI and MCP**, at commit `56cac97`, and
  the open proposal for authorization decisions, #844. Mapping in
  [`audit-log-schema.md`](./audit-log-schema.md).
  <https://github.com/open-telemetry/semantic-conventions-genai>

## Model Context Protocol

- **MCP roadmap**: <https://blog.modelcontextprotocol.io/posts/mcp-roadmap/>
  — "Agent Identity & Enterprise Security" workstream names DPoP + Workload
  Identity Federation explicitly.
- **MCP Authorization specification**: <https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization>
- **MCP Python SDK** (`mcp` 2.x, `MCPServer` = the old `FastMCP`):
  <https://github.com/modelcontextprotocol/python-sdk>

## Agent Payments Protocol (AP2)

- **AP2 v0.2, Payment Mandate**: names and meanings of the constraints in `guard/policy.py`.
  <https://github.com/google-agentic-commerce/AP2/blob/main/docs/ap2/payment_mandate.md>
- **Schema of the open Payment Mandate**:
  <https://github.com/google-agentic-commerce/AP2/blob/main/code/sdk/schemas/ap2/open_payment_mandate.json>
- This repo is not an AP2 implementation. The mapping, and the v0.1 names, are in
  [`threat-model.md`](./threat-model.md).

## Threats

- **CoSAI WS4, MCP security**: the threats MCP-T1 to MCP-T12.
  <https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/blob/main/whitepapers/model-context-protocol-security.md>
- **OWASP MCP Top 10, MCP03:2025 Tool Poisoning**: the threat behind the tool pins.
  <https://owasp.org/www-project-mcp-top-10/> → `guard/tool_pins.py`.
- **MCP specification, Tools**: the definition fields and the `list_changed` notice. It says that
  clients must treat annotations as untrusted unless the server is trusted.
  <https://modelcontextprotocol.io/specification/2025-06-18/server/tools>

## Adjacent, not implemented here

- **Okta Agent SSO**: short-lived tokens for agents as directory identities.
- **Cloudflare MCP Portal and WriteGuard**: a policy layer in front of MCP servers.
  <https://blog.cloudflare.com/mcp-portal-writeguard-private-beta/>
