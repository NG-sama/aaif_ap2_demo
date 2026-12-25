"""The approval queue: payments above the user's threshold wait here for a person.

An approval is a statement signed by the key that signed the mandate, over the
exact facts of one payment. The row's ``state`` alone never pays: when the agent
retries, the signed facts are compared with the cart as it is then.

Requests live in the ledger's SQLite file, so using up an approval and recording
the payment are one transaction. Nothing here is reachable from the MCP server
except ``resolve`` and ``status``, and neither can approve.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import asdict, dataclass, fields
from enum import StrEnum
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from .. import crypto
from .ledger import connect
from .mandate import Mandate, MandateError, check_signature
from .policy import Decision, Outcome, Reason

# Its own type, so a signed mandate can never be read as an approval.
JWS_TYP = "aaif-demo-approval+jwt"
# A flood of requests wears a person down until they approve without reading.
MAX_PENDING_PER_MANDATE = 5

DENIED = "approval_denied"
INVALID = "approval_invalid"
QUEUE_FULL = "approval_queue_full"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    approval_id  TEXT PRIMARY KEY,
    state        TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'expired', 'consumed')),
    cart_id      TEXT NOT NULL,
    items_hash   TEXT NOT NULL,
    amount_minor INTEGER NOT NULL,
    currency     TEXT NOT NULL,
    payee_id     TEXT NOT NULL,
    agent_jkt    TEXT NOT NULL,
    mandate_id   TEXT NOT NULL,
    issuer_jkt   TEXT NOT NULL,     -- the user key that must sign
    payee_name   TEXT NOT NULL,     -- for display only
    items_json   TEXT NOT NULL,     -- for display; must hash to items_hash
    reasons      TEXT NOT NULL,
    expires_at   INTEGER NOT NULL,
    statement    TEXT               -- the signed decision, if there is one
) STRICT;
CREATE INDEX IF NOT EXISTS approvals_by_cart ON approvals (cart_id);
"""


class State(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    CONSUMED = "consumed"


class ApprovalError(ValueError):
    """The person's action cannot be carried out. The text is for them."""


@dataclass(frozen=True)
class Facts:
    """What the person signs. If any of it differs at payment time, the approval is void."""

    cart_id: str
    items_hash: str
    amount_minor: int
    currency: str
    payee_id: str
    agent_jkt: str
    mandate_id: str


@dataclass(frozen=True)
class ApprovalRequest:
    approval_id: str
    state: State
    facts: Facts
    issuer_jkt: str
    payee_name: str
    items_json: str
    reasons: tuple[str, ...]
    expires_at: int
    statement: str | None

    def items(self) -> list[dict[str, Any]]:
        """The cart lines, only if they are the ones the signature will cover."""
        if hash_items(self.items_json) != self.facts.items_hash:
            raise ApprovalError("the stored cart lines do not match their hash; do not approve this")
        return json.loads(self.items_json)


def freeze_items(items: list[dict[str, Any]]) -> str:
    return json.dumps(items, separators=(",", ":"), sort_keys=True)


def hash_items(frozen: str) -> str:
    return crypto.b64u_encode(hashlib.sha256(frozen.encode()).digest())


# --------------------------------------------------------------------------- #
# The payment side, called inside the ledger's transaction
# --------------------------------------------------------------------------- #
def resolve(
    db: sqlite3.Connection,
    facts: Facts,
    *,
    decision: Decision,
    mandate: Mandate,
    payee_name: str,
    items_json: str,
    ttl_seconds: int,
    now: int,
) -> tuple[Decision, str | None]:
    """Turn a NEEDS_APPROVAL into an ALLOW, a DENY, or a request that waits.

    An ALLOW stays one, unless a person denied this cart. The threshold can cover a
    period, so a cart that needed a person can stop needing one when time passes.
    """
    if decision.outcome is Outcome.ALLOW:
        found = _latest(db, facts.cart_id, facts.agent_jkt, facts.mandate_id, now=now)
        if found is not None and found.state is State.DENIED:
            return _deny(DENIED, "a person denied this payment"), found.approval_id
        if found is not None:  # it is about to be paid, so do not leave the question open
            db.execute(
                "UPDATE approvals SET state = 'expired' WHERE approval_id = ? AND state IN ('pending', 'approved')",
                (found.approval_id,),
            )
        return decision, None
    db.execute(
        "UPDATE approvals SET state = 'expired' WHERE state IN ('pending', 'approved') AND expires_at <= ?", (now,)
    )
    found = _latest(db, facts.cart_id, facts.agent_jkt, facts.mandate_id, now=now)
    if found is None or found.state is State.EXPIRED:
        return _open_request(db, facts, decision, mandate, payee_name, items_json, ttl_seconds, now)
    if found.state is State.DENIED:
        return _deny(DENIED, "a person denied this payment"), found.approval_id
    if found.facts != facts:
        return _deny(INVALID, "the payment is not the one in the request"), found.approval_id
    if found.state is State.PENDING:
        return decision, found.approval_id
    if found.state is not State.APPROVED:
        return _deny(INVALID, f"the approval is {found.state}"), found.approval_id
    # The mandate is already verified, so its issuer is trusted and is not the agent.
    if problem := _statement_problem(found.statement, "approve", found.approval_id, facts, mandate.issuer_jkt, now):
        return _deny(INVALID, problem), found.approval_id
    db.execute("UPDATE approvals SET state = 'consumed' WHERE approval_id = ?", (found.approval_id,))
    return Decision(Outcome.ALLOW), found.approval_id


def _open_request(
    db: sqlite3.Connection,
    facts: Facts,
    decision: Decision,
    mandate: Mandate,
    payee_name: str,
    items_json: str,
    ttl_seconds: int,
    now: int,
) -> tuple[Decision, str | None]:
    waiting = db.execute(
        "SELECT COUNT(*) FROM approvals WHERE mandate_id = ? AND state = 'pending'", (mandate.mandate_id,)
    ).fetchone()[0]
    if waiting >= MAX_PENDING_PER_MANDATE:
        return _deny(QUEUE_FULL, f"{waiting} requests are already waiting"), None
    row = {
        "approval_id": "apr-" + secrets.token_hex(8),
        "state": State.PENDING.value,
        **asdict(facts),
        "issuer_jkt": mandate.issuer_jkt,
        "payee_name": payee_name,
        "items_json": items_json,
        "reasons": json.dumps([f"{r.code}: {r.detail}" for r in decision.reasons]),
        "expires_at": min(now + ttl_seconds, mandate.exp),
    }
    db.execute(f"INSERT INTO approvals ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
    return decision, row["approval_id"]


def _statement_problem(
    statement: str | None, decision: str, approval_id: str, facts: Facts, issuer_jkt: str, now: int
) -> str | None:
    """Why the signed statement does not decide this payment, or None if it does."""
    try:
        payload, signer_jkt = check_signature(statement, typ=JWS_TYP)
    except MandateError as exc:
        return f"unusable statement ({exc})"
    if signer_jkt != issuer_jkt:
        return "not signed by the key that signed the mandate"
    if not isinstance(payload, dict) or type(payload.get("exp")) is not int or now >= payload["exp"]:
        return "the signed statement has expired"
    signed = {k: v for k, v in payload.items() if k not in ("iat", "exp")}
    if signed != _claims(approval_id, signer_jkt, facts, decision):
        return "the signed facts are not this payment"
    return None


def _claims(approval_id: str, issuer_jkt: str, facts: Facts, decision: str = "approve") -> dict[str, Any]:
    return {"jti": approval_id, "iss": issuer_jkt, "decision": decision, **asdict(facts)}


def _deny(code: str, detail: str) -> Decision:
    return Decision(Outcome.DENY, (Reason(code, detail),))


# --------------------------------------------------------------------------- #
# The person's side, and read-only status
# --------------------------------------------------------------------------- #
class ApprovalQueue:
    """Raises ``sqlite3.Error`` if storage fails."""

    def __init__(self, path: Path):
        self._path = path
        with closing(connect(path)) as db:
            db.executescript(_SCHEMA)

    def list(self, now: int | None = None) -> list[ApprovalRequest]:
        now = int(time.time()) if now is None else now
        with closing(connect(self._path)) as db:
            return [_from_row(r, now) for r in _rows(db, "SELECT * FROM approvals ORDER BY rowid")]

    def get(self, approval_id: str, now: int | None = None) -> ApprovalRequest:
        for request in self.list(now):
            if request.approval_id == approval_id:
                return request
        raise ApprovalError("there is no such approval request")

    def status(self, cart_id: str, agent_jkt: str) -> ApprovalRequest | None:
        """The caller's newest request for a cart. Reads only."""
        with closing(connect(self._path)) as db:
            return _latest(db, cart_id, agent_jkt, now=int(time.time()))

    def approve(self, request: ApprovalRequest, user_key: ec.EllipticCurvePrivateKey, now: int | None = None) -> None:
        """Sign exactly the request that was shown, then move it from pending to approved."""
        now = int(time.time()) if now is None else now
        signer_jkt = crypto.key_thumbprint(user_key)
        if signer_jkt != request.issuer_jkt:
            raise ApprovalError("this key did not sign the mandate, so it cannot approve the payment")
        request.items()  # raises if the lines are not the ones being signed
        payload = {
            **_claims(request.approval_id, signer_jkt, request.facts),
            "iat": now,
            "exp": request.expires_at,
        }
        header = {"typ": JWS_TYP, "alg": crypto.JOSE_ALG, "jwk": crypto.public_jwk(user_key)}
        self._move(
            request.approval_id, (State.PENDING,), State.APPROVED, now, crypto.jws_sign(header, payload, user_key)
        )

    def submit(self, statement: str, now: int | None = None) -> ApprovalRequest:
        """Take a decision that the person signed on another device, and return the request it decided.

        Whoever carries the statement here needs no trust. It counts only if the key that
        signed the mandate also signed it, over exactly the facts this ledger holds.
        """
        now = int(time.time()) if now is None else now
        try:
            payload, _ = check_signature(statement, typ=JWS_TYP)
        except MandateError as exc:
            raise ApprovalError(f"unusable statement ({exc})") from exc
        claims = payload if isinstance(payload, dict) else {}
        request, decision = self.get(claims.get("jti"), now), claims.get("decision")
        if decision not in ("approve", "deny"):
            raise ApprovalError("the statement neither approves nor denies")
        problem = _statement_problem(statement, decision, request.approval_id, request.facts, request.issuer_jkt, now)
        if problem:
            raise ApprovalError(problem)
        if decision == "approve":
            request.items()  # raises if the stored lines are not the ones that were signed
            self._move(request.approval_id, (State.PENDING,), State.APPROVED, now, statement)
        else:
            self._move(request.approval_id, (State.PENDING, State.APPROVED), State.DENIED, now, statement)
        return self.get(request.approval_id, now)

    def deny(self, approval_id: str, now: int | None = None) -> None:
        """Refuse a request, or take back an approval that has not been used."""
        now = int(time.time()) if now is None else now
        self._move(approval_id, (State.PENDING, State.APPROVED), State.DENIED, now, None)

    def _move(self, approval_id: str, before: tuple[State, ...], after: State, now: int, statement: str | None) -> None:
        # One conditional UPDATE: of two people deciding at once, one gets rowcount 0.
        with closing(connect(self._path)) as db:
            changed = db.execute(
                "UPDATE approvals SET state = ?, statement = ? WHERE approval_id = ? AND expires_at > ? "
                f"AND state IN ({', '.join('?' * len(before))})",
                (after.value, statement, approval_id, now, *(s.value for s in before)),
            ).rowcount
        if not changed:
            raise ApprovalError(f"this request is already {self.get(approval_id, now).state}")


def _latest(
    db: sqlite3.Connection, cart_id: str, agent_jkt: str, mandate_id: str | None = None, *, now: int
) -> ApprovalRequest | None:
    rows = _rows(
        db,
        "SELECT * FROM approvals WHERE cart_id = ? AND agent_jkt = ? AND mandate_id = COALESCE(?, mandate_id) "
        "ORDER BY rowid DESC LIMIT 1",
        (cart_id, agent_jkt, mandate_id),
    )
    return _from_row(rows[0], now) if rows else None


def _rows(db: sqlite3.Connection, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
    cursor = db.cursor()
    cursor.row_factory = sqlite3.Row
    return cursor.execute(sql, params).fetchall()


def _from_row(row: sqlite3.Row, now: int) -> ApprovalRequest:
    state = State(row["state"])
    if state in (State.PENDING, State.APPROVED) and now >= row["expires_at"]:
        state = State.EXPIRED  # a write may not have recorded it yet
    return ApprovalRequest(
        approval_id=row["approval_id"],
        state=state,
        facts=Facts(**{f.name: row[f.name] for f in fields(Facts)}),
        issuer_jkt=row["issuer_jkt"],
        payee_name=row["payee_name"],
        items_json=row["items_json"],
        reasons=tuple(json.loads(row["reasons"])),
        expires_at=row["expires_at"],
        statement=row["statement"],
    )
