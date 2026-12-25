"""Carry held payments to the approval console, and signed decisions back.

The console is not trusted. It gets a copy of each request, and every statement it
returns goes through ``ApprovalQueue.submit``, which checks the signature against
this ledger. This side only calls out, so the guard needs no open port.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

import httpx2

from .approvals import ApprovalError, ApprovalQueue, ApprovalRequest, State

TOKEN_VARIABLE = "APPROVAL_CONSOLE_TOKEN"
MAX_REQUESTS = 100  # the console takes no more in one call
KEEP_REPORTING_SECONDS = 24 * 3600  # so that the console learns how a request ended
_REPORT = "mutation ($requests: [ReportInput!]!) { report(requests: $requests) { statement } }"


class ConsoleError(Exception):
    """The console cannot be reached, or did not answer as it should. Trying again can help."""


class Refused(ConsoleError):
    """The console understood the call and refused it."""

    def __init__(self, message: str, code: str | None):
        super().__init__(message)
        self.code = code


def open_client(url: str, token: str, transport: httpx2.BaseTransport | None = None) -> httpx2.Client:
    parts = urlsplit(url)
    local = parts.hostname in ("localhost", "127.0.0.1", "::1")
    if not parts.hostname or parts.scheme not in ("https", "http") or (parts.scheme == "http" and not local):
        raise ValueError("the console address must start with https:// (http:// only for localhost)")
    headers = {"Authorization": f"Bearer {token}"}
    return httpx2.Client(base_url=url, headers=headers, timeout=10, transport=transport)


def sync(
    queue: ApprovalQueue, client: httpx2.Client, user_jkt: str, tell: Callable[[str], None], now: int | None = None
) -> None:
    """Report this user's requests once, and carry out the decisions that come back."""
    now = int(time.time()) if now is None else now
    for decision in _report(client, _to_report(queue, user_jkt, now), tell):
        try:
            request = queue.submit(decision["statement"], now)
            tell(f"{request.state} {request.approval_id}")
        except ApprovalError as exc:
            tell(f"refused a statement from the console: {exc}")


def _to_report(queue: ApprovalQueue, user_jkt: str, now: int) -> list[ApprovalRequest]:
    """The user's requests, open ones first. Those of other users never leave this host."""
    mine = [r for r in queue.list(now) if r.issuer_jkt == user_jkt and r.expires_at > now - KEEP_REPORTING_SECONDS]
    mine.sort(key=lambda r: (r.state not in (State.PENDING, State.APPROVED), -r.expires_at))
    return mine[:MAX_REQUESTS]


def _report(client: httpx2.Client, requests: list[ApprovalRequest], tell: Callable[[str], None]) -> list[dict]:
    try:
        return _call(client, requests)
    except Refused as exc:
        if exc.code != "REFUSED" or not requests:
            raise
    # One bad request, such as a huge cart, must not keep the others from the person.
    decisions = []
    for request in requests:
        try:
            decisions += _call(client, [request])
        except Refused as exc:
            tell(f"the console does not take {request.approval_id}: {exc}")
    return decisions


def _call(client: httpx2.Client, requests: list[ApprovalRequest]) -> list[dict]:
    body = {"query": _REPORT, "variables": {"requests": [_input(r) for r in requests]}}
    try:
        answer = client.post("/graphql", json=body)
        result = answer.json()
        if errors := result.get("errors"):
            raise Refused(str(errors[0]["message"]), errors[0].get("extensions", {}).get("code"))
        decisions = result["data"]["report"]
        if not all(isinstance(d["statement"], str) for d in decisions):
            raise TypeError("statement is not text")
    except httpx2.HTTPError as exc:
        raise ConsoleError(f"the console does not answer ({exc})") from exc
    except (ValueError, LookupError, TypeError, AttributeError) as exc:
        raise ConsoleError(f"unexpected answer from the console (HTTP {answer.status_code})") from exc
    return decisions


def _input(r: ApprovalRequest) -> dict[str, Any]:
    return {
        "approvalId": r.approval_id,
        "status": "PAID" if r.state is State.CONSUMED else r.state.name,
        "cartId": r.facts.cart_id,
        "itemsHash": r.facts.items_hash,
        "amountMinor": r.facts.amount_minor,
        "currency": r.facts.currency,
        "payeeId": r.facts.payee_id,
        "agentJkt": r.facts.agent_jkt,
        "mandateId": r.facts.mandate_id,
        "payeeName": r.payee_name,
        "itemsJson": r.items_json,
        "reasons": list(r.reasons),
        "expiresAt": r.expires_at,
    }
