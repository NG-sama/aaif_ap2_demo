"""The SQLite spend ledger: what has been paid, for which cart, under which mandate.

Deciding a payment and recording it happen in one ``BEGIN IMMEDIATE`` transaction.
SQLite lets one writer in at a time, across threads and processes, so a second
payment cannot read the spending until the first one is on disk. The cart id is
the primary key, so a cart can be paid once.

A payment exists if and only if its row is committed. Balances are derived from
the same rows, so they cannot disagree with the spending limits.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .policy import MAX_APPROVAL_PERIOD_SECONDS, Decision, Outcome, Reason, SpendState
from .risk import HISTORY_SECONDS, MAX_HISTORY, Past

log = logging.getLogger(__name__)

LOCK_TIMEOUT_SECONDS = 5

_SCHEMA = """
CREATE TABLE IF NOT EXISTS payments (
    cart_id      TEXT PRIMARY KEY,
    payer        TEXT NOT NULL,
    mandate_id   TEXT,              -- NULL when the guard was off
    amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
    paid_at      INTEGER NOT NULL,
    receipt      TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS payments_by_mandate ON payments (mandate_id);
CREATE INDEX IF NOT EXISTS payments_by_payer ON payments (payer, paid_at);
"""


@dataclass(frozen=True)
class Payment:
    cart_id: str
    payer: str  # the key thumbprint, or the static client id in bearer mode
    mandate_id: str | None
    amount_minor: int


@dataclass(frozen=True)
class Settlement:
    decision: Decision
    receipt: dict[str, Any] | None = None  # set exactly when the cart is paid
    repeated: bool = False  # paid by an earlier call; no money moved now
    approval_id: str | None = None  # the request a person decides, or decided
    mandate_id: str | None = None  # the mandate it was decided under
    risk: dict[str, Any] | None = None  # for the audit log only. It has no effect on the decision


class Ledger:
    """Raises ``sqlite3.Error`` if storage fails. No payment is recorded then."""

    def __init__(self, path: Path):
        self._path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(connect(self._path)) as db:
            db.executescript(_SCHEMA)

    def settle(
        self,
        payment: Payment,
        *,
        decide: Callable[[SpendState, int], Decision],
        make_receipt: Callable[[int, str | None], dict[str, Any]],
        resolve: Callable[[sqlite3.Connection, Decision, int], tuple[Decision, str | None]] | None = None,
        watch: Callable[[list[Past], int], dict[str, Any] | None] | None = None,
        record: Callable[[Settlement], Settlement] = lambda settlement: settlement,
    ) -> Settlement:
        """Decide and record one payment atomically. Only an ALLOW is recorded as paid.

        ``resolve`` consults the approval queue in the same transaction, so an
        approval is used up if and only if its payment is recorded. It is not called
        for DENY, so an approval cannot lift a hard deny. It is called for ALLOW too,
        because a cart that a person denied must stay denied.

        ``watch`` scores the payment after the decision is final. Its answer goes to
        ``record`` and nowhere else.

        ``record`` writes the audit line just before COMMIT. If it raises, nothing is
        paid. A crash after it leaves a line without a payment, never the reverse.
        """
        with closing(connect(self._path)) as db:
            # IMMEDIATE takes the write lock before the read. Closing without COMMIT rolls back.
            db.execute("BEGIN IMMEDIATE")
            if earlier := _earlier(db, payment.cart_id, payment.payer):
                return record(earlier)
            now = int(time.time())  # read after any wait for the lock
            decision = decide(_spend_state(db, payment.mandate_id, now), now)
            approval_id = None
            if decision.outcome is not Outcome.DENY and resolve is not None:
                decision, approval_id = resolve(db, decision, now)
            risk = _watched(db, payment.payer, now, watch)
            if decision.outcome is not Outcome.ALLOW:
                refused = record(
                    Settlement(decision, approval_id=approval_id, mandate_id=payment.mandate_id, risk=risk)
                )
                db.execute("COMMIT")  # keeps a new approval request; no payment was written
                return refused
            receipt = make_receipt(now, approval_id)
            db.execute(
                "INSERT INTO payments VALUES (?, ?, ?, ?, ?, ?)",
                (payment.cart_id, payment.payer, payment.mandate_id, payment.amount_minor, now, json.dumps(receipt)),
            )
            paid = record(
                Settlement(decision, receipt, approval_id=approval_id, mandate_id=payment.mandate_id, risk=risk)
            )
            db.execute("COMMIT")
            return paid

    def earlier_settlement(self, cart_id: str, payer: str) -> Settlement | None:
        """The result of an earlier payment of this cart, or None if it is unpaid."""
        with closing(connect(self._path)) as db:
            return _earlier(db, cart_id, payer)

    def spend_state(self, mandate_id: str) -> SpendState:
        with closing(connect(self._path)) as db:
            return _spend_state(db, mandate_id, int(time.time()))

    def decision_ids(self) -> list[str | None]:
        """The audit decision behind every payment. None if it was paid before there was an audit log."""
        with closing(connect(self._path)) as db:
            receipts = db.execute("SELECT receipt FROM payments ORDER BY rowid").fetchall()
        return [json.loads(r)["receipt"].get("decision_id") for (r,) in receipts]

    def total_paid_minor(self) -> int:
        with closing(connect(self._path)) as db:
            return db.execute("SELECT COALESCE(SUM(amount_minor), 0) FROM payments").fetchone()[0]


def connect(path: Path) -> sqlite3.Connection:
    # One connection per operation: tools run in worker threads. autocommit=True
    # stops the sqlite3 module from opening transactions of its own.
    return sqlite3.connect(path, timeout=LOCK_TIMEOUT_SECONDS, autocommit=True)


def _earlier(db: sqlite3.Connection, cart_id: str, payer: str) -> Settlement | None:
    row = db.execute("SELECT payer, receipt FROM payments WHERE cart_id = ?", (cart_id,)).fetchone()
    if row is None:
        return None
    if row[0] != payer:  # do not hand one caller's receipt to another
        return Settlement(Decision(Outcome.DENY, (Reason("cart_already_paid", "paid by another caller"),)))
    receipt = json.loads(row[1])
    facts = receipt["receipt"]
    return Settlement(
        Decision(Outcome.ALLOW),
        receipt,
        repeated=True,
        approval_id=facts.get("approval_id"),
        mandate_id=facts.get("mandate_id"),
    )


def _watched(
    db: sqlite3.Connection,
    payer: str,
    now: int,
    watch: Callable[[list[Past], int], dict[str, Any] | None] | None,
) -> dict[str, Any] | None:
    try:
        return watch(_history(db, payer, now), now) if watch is not None else None
    except Exception:  # only a score: a payment must not depend on it
        log.exception("no risk score for this payment")
        return None


def _history(db: sqlite3.Connection, payer: str, now: int) -> list[Past]:
    """What this agent paid before, oldest first, across all its mandates."""
    rows = db.execute(
        "SELECT paid_at, amount_minor, json_extract(receipt, '$.receipt.payee.id') FROM payments "
        "WHERE payer = ? AND paid_at > ? ORDER BY paid_at DESC, rowid DESC LIMIT ?",
        (payer, now - HISTORY_SECONDS, MAX_HISTORY),
    ).fetchall()
    return [Past(*row) for row in reversed(rows)]


def _spend_state(db: sqlite3.Connection, mandate_id: str | None, now: int) -> SpendState:
    spent, uses, last = db.execute(
        "SELECT COALESCE(SUM(amount_minor), 0), COUNT(*), MAX(paid_at) FROM payments WHERE mandate_id = ?",
        (mandate_id,),
    ).fetchone()
    unapproved = db.execute(
        "SELECT paid_at, amount_minor FROM payments WHERE mandate_id = ? AND paid_at > ? "
        "AND json_extract(receipt, '$.receipt.approval_id') IS NULL",
        (mandate_id, now - MAX_APPROVAL_PERIOD_SECONDS),
    ).fetchall()
    return SpendState(spent_minor=spent, uses=uses, last_used_at=last, unapproved=tuple(unapproved))
