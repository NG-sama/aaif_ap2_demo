# The audit log

`guard-audit.log` (path: `AUDIT_LOG_PATH`) holds one JSON line per decision. Every
tool call that reaches the server gets a line, with the guard on or off. Fields are
in [`audit-log.schema.json`](./audit-log.schema.json), and the tests check real
records against that file.

It answers two questions: which key asked for what, and was the answer changed
afterwards?

```bash
uv run dpop-demo audit verify                    # names the first bad line, exit code 1
uv run dpop-demo audit head > head.jws           # keep this on another host
uv run dpop-demo audit verify --head head.jws    # also finds lines cut off the end
uv run dpop-demo audit report --json
```

With `GUARD_TOOL_PINS=1` the demo client adds lines to the same file. A `tools/list` line with
`deny` means that tools differ from what the user signed, with one reason per tool (at most 15).
It is written when the differences are first seen in a session. Each refused call gets its own
line under the tool's name. The user's approval is a signed statement in the pin file, not a line here.

## Encoding

1. A record is JSON with sorted keys, no spaces, and everything outside printable
   ASCII as lower-case `\uXXXX`. In Python: `json.dumps(record, sort_keys=True,
   separators=(",", ":"))`. All numbers are integers.
2. `sig` signs those bytes, without the `sig` field. It is a detached ES256 JWS
   (RFC 7515, appendix F): `header..signature`. The header is exactly `typ`
   (`aaif-demo-audit+jws`), `alg` and the public `jwk`. The verifier must already
   trust the thumbprint of that key.
3. The line is the record with `sig`, in the same encoding, then `\n`.
4. `prev_hash` is the SHA-256 of the line before, with its `sig`, without its `\n`.
   For the first line it is 32 zero bytes. Digests are base64url without padding.
5. `seq` starts at 1 and goes up by 1.

A line in any other encoding fails, even if it means the same. This is RFC 8785
(JCS) except for the ASCII rule. That rule keeps the file safe to print in a
terminal, because agents choose their own `client_id`.

`arguments_digest` is the SHA-256 of the tool arguments in the same encoding.
Arguments can hold floats, printed as Python prints them. A digest is not
encryption: someone who can guess the arguments can check the guess.

## What `verify` finds

| Change | Result |
|---|---|
| a line edited | `signature_invalid` or `not_a_record` at that line |
| a line removed, moved, or copied in | `sequence_wrong` at the first line out of place |
| a line swapped with one from another log of this server | `chain_broken` |
| a line signed by another key | `signer_untrusted` |
| **lines removed at the end** | **not visible in the file.** `--head` finds it, back to the saved head |
| payment lines removed at the end, ledger intact | "payments in the ledger have no record" |

Limits:

- **A log cut at the end looks like a shorter, valid log.** So does an older log of
  the same server put in its place. Only something kept elsewhere can show it. Save
  heads often: lines written after the last one are not covered.
- Someone who holds the server key can write a new log that verifies. A saved head
  exposes that too, for the lines before it.
- The log shows what the server decided, not that it was right.
- Requests refused before they reach a tool (`401`) are not in it.
- A person's approve or deny is not in it. An approval is a signed statement in the
  ledger, found by `approval_id`. A denial shows when the agent next asks.
- `reasons[].detail` can hold limits and totals. Do not show the log to the agent.

## Reading the fields

- **`allow` means allowed, not paid.** The line is written just before the payment
  commits, so a crash can leave an `allow` with no payment. The ledger decides.
  `verify` counts these, and `report` leaves them out of the spending.
- `decision_id` is also in the signed receipt. A repeat has the id of the first
  decision and `repeated: true`.
- `guard_duration_us` covers the ledger read, any wait for the ledger lock, the
  mandate check and the policy. It leaves out writing this line and the commit.
  `report` gives the median and the nearest-rank p95, without repeats.
- `risk` holds the model name and a score from 0 to 10,000, or null. It ranks payments and is not a
  probability. It is written after the decision and never changes it. Older records do not have the field.
- `dropped_bytes` above 0 means a crash left part of a line, which was removed. No
  answer was given for it.

## Names used by OpenTelemetry

I checked the OpenTelemetry GenAI and MCP conventions at commit
[`56cac97`](https://github.com/open-telemetry/semantic-conventions-genai/tree/56cac97c800e7b669d0328098cf036583083690d)
(2026-12-24). They name the tool call but not the decision. An open pull request,
[#844](https://github.com/open-telemetry/semantic-conventions-genai/pull/844), adds a
`gen_ai.authorization.decision` event. It says that the event is not an audit log
and that the durable record is kept separately. This log is such a record. Its names
stay local, because the published ones are marked "development" and the others are
not merged.

| Field here | OpenTelemetry name | Status | Difference |
|---|---|---|---|
| `tool` | `gen_ai.tool.name` | development | none |
| (always a tool call) | `gen_ai.operation.name` = `execute_tool`, `mcp.method.name` = `tools/call` | development | implied, not stored |
| `arguments_digest` | `gen_ai.tool.call.arguments` | development, opt-in | they carry the content, this holds a digest |
| `decision_id` | `gen_ai.authorization.decision.id` | proposed in #844 | none |
| `outcome` | `gen_ai.authorization.decision.outcome` | proposed in #844 | `allow` = `approved`, `deny` = `denied`. `needs_approval` has no event there |
| `reasons[].code` | `gen_ai.authorization.decision.reason` | proposed in #844 | a list here, one code there |
| `mandate_id` | `gen_ai.authorization.policy.id` | proposed in #844 | the mandate is the policy |
| `approval_id` present on an `allow` | `gen_ai.authorization.decider.type` = `human` | proposed in #844 | otherwise `policy_engine` |
| `agent.jkt`, `agent.client_id` | none | | `gen_ai.agent.id` is for an id that a hosting provider assigns |
| `cart_hash`, `payee_id`, `amount_minor`, `currency` | none | | |
| `seq`, `prev_hash`, `sig` | none | | |
