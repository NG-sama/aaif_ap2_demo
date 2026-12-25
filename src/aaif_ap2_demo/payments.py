"""The toy payment desk behind the MCP tools: a merchant catalog, carts and payment.

Nothing here is real. There is one pretend payer and one pretend settlement
account. Amounts are integer cents inside; the tools show dollars.
"""

from __future__ import annotations

import json
import logging
import secrets
import sqlite3
import time
from collections.abc import Callable
from decimal import Decimal
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from . import crypto
from .config import Settings
from .guard import approvals, audit
from .guard.enforce import explain, find_mandate, refusal, status_result
from .guard.ledger import Ledger, Payment, Settlement
from .guard.mandate import Mandate, MandateError
from .guard.policy import Decision, Outcome, PaymentRequest, Reason, SpendState, evaluate, review_limit
from .guard.risk import Past, ShadowScorer

log = logging.getLogger(__name__)

CURRENCY = "USD"
# Keeps every total far below SQLite's 64-bit integer limit.
MAX_CART_MINOR = 10**12

# The agent picks a payee by id. Name and category always come from here, so the
# agent cannot describe a casino as a bookshop. Categories are ISO 18245 codes.
MERCHANTS: dict[str, dict[str, str]] = {
    "m1": {"id": "m1", "name": "Demo Books", "category": "5942"},
    "m2": {"id": "m2", "name": "Demo Stationery", "category": "5943"},
    "m3": {"id": "m3", "name": "Demo Casino", "category": "7995"},
}

_OPENING_MINOR = {"acct-alice": 250_00, "acct-merchant": 0}


class PaymentDesk:
    def __init__(self, settings: Settings, server_key: Callable[[], ec.EllipticCurvePrivateKey]):
        self._settings = settings
        self._server_key = server_key
        self._audit = audit.AuditLog(settings.audit_log_path, server_key)
        self._ledger = Ledger(settings.ledger_path)
        self._approvals = approvals.ApprovalQueue(settings.ledger_path)  # same file, so one transaction
        self._scorer = ShadowScorer() if settings.risk_shadow else None
        self._carts: dict[str, dict[str, Any]] = {}

    def balance(self, account: str) -> float | None:
        if account not in _OPENING_MINOR:
            return None
        paid = self._ledger.total_paid_minor()
        return (_OPENING_MINOR[account] + (paid if account == "acct-merchant" else -paid)) / 100

    def create_cart(self, items: list[dict[str, Any]], payee_id: str | None = None) -> dict[str, Any]:
        """Freeze a cart, or return a refusal. A cart without a payee cannot pass the guard."""
        if payee_id is not None and payee_id not in MERCHANTS:
            return refusal("payee_unknown")
        try:
            total_minor = _cart_total_minor(items)
        except ValueError as exc:
            return refusal("cart_invalid", detail=str(exc))
        frozen = approvals.freeze_items(items)
        cart = {
            # Random, because the ledger remembers cart ids for ever.
            "cart_id": "cart-" + secrets.token_hex(8),
            "payee": MERCHANTS[payee_id] if payee_id is not None else None,
            "items": json.loads(frozen),
            "total": total_minor / 100,
            "total_minor": total_minor,
            "currency": CURRENCY,
            "items_hash": approvals.hash_items(frozen),
            "created_at": int(time.time()),
        }
        self._carts[cart["cart_id"]] = cart
        return cart

    def authorize(self, principal: dict[str, Any], cart_id: str, max_amount: float) -> dict[str, Any]:
        """Pay a cart at most once. Every answer has its line in the audit log before it is given."""
        started = time.perf_counter_ns()
        decision_id = "dec-" + secrets.token_hex(8)

        def record(settlement: Settlement) -> Settlement:
            receipt = settlement.receipt["receipt"] if settlement.receipt else None
            self._audit.append(
                audit.build_record(
                    tool="authorize_payment",
                    principal=principal,
                    arguments={"cart_id": cart_id, "max_amount": max_amount},
                    outcome=settlement.decision.outcome,
                    reasons=settlement.decision.reasons,
                    facts=receipt or self._carts.get(cart_id),
                    # A repeat is not a new decision. It names the one that paid.
                    decision_id=receipt.get("decision_id") if receipt else decision_id,
                    repeated=settlement.repeated,
                    mandate_id=settlement.mandate_id,
                    approval_id=settlement.approval_id,
                    guard_duration_us=(time.perf_counter_ns() - started) // 1000,
                    risk=settlement.risk,
                )
            )
            return settlement

        try:
            try:
                settlement = self._settle(principal, cart_id, max_amount, decision_id, record)
            except MandateError as exc:
                settlement = record(_denied(exc.code, str(exc)))
            except sqlite3.Error as exc:
                # If COMMIT itself failed, an "allow" line is already there. This one follows it, with a new id.
                decision_id = "dec-" + secrets.token_hex(8)
                settlement = record(_denied("spend_state_unavailable", str(exc)))
        except audit.AuditError as exc:
            log.error("payment refused: %s", exc)
            return refusal(audit.UNAVAILABLE)
        return settlement.receipt or explain(settlement.decision, settlement.approval_id)

    def record_call(
        self,
        tool: str,
        principal: dict[str, Any],
        arguments: dict[str, Any],
        result: dict[str, Any],
    ) -> dict[str, Any]:
        """Log a call of any other tool, and return its result only if that worked."""
        reasons = [Reason(code, "") for code in result.get("reasons", ())]
        content = audit.build_record(
            tool=tool,
            principal=principal,
            arguments=arguments,
            outcome=result.get("outcome", Outcome.ALLOW),
            reasons=reasons,
            facts=result if tool == "create_cart" else self._carts.get(arguments.get("cart_id")),
            approval_id=result.get("approval_id"),
        )
        try:
            self._audit.append(content)
        except audit.AuditError as exc:
            log.error("%s refused: %s", tool, exc)
            return refusal(audit.UNAVAILABLE)
        return result

    def status(self, principal: dict[str, Any], cart_id: str) -> dict[str, Any]:
        """Where the caller's own payment stands. Changes nothing, so an agent can poll it."""
        payer = _payer(principal)
        try:
            if earlier := self._ledger.earlier_settlement(cart_id, payer):
                return status_result(cart_id, "paid") if earlier.receipt else explain(earlier.decision)
            request = self._approvals.status(cart_id, payer)
        except sqlite3.Error:
            return refusal("spend_state_unavailable")
        if request is None:
            return status_result(cart_id, "not_requested") if cart_id in self._carts else refusal("cart_unknown")
        if request.state is approvals.State.CONSUMED:  # used up, yet the ledger has no payment
            return refusal(approvals.INVALID)
        return status_result(cart_id, request.state.value, request)

    def _settle(
        self,
        principal: dict[str, Any],
        cart_id: str,
        max_amount: float,
        decision_id: str,
        record: Callable[[Settlement], Settlement],
    ) -> Settlement:
        payer = _payer(principal)
        # A retry gets its receipt even if the server restarted or the mandate has ended since.
        if earlier := self._ledger.earlier_settlement(cart_id, payer):
            return record(earlier)
        cart = self._carts.get(cart_id)
        if cart is None:
            return record(_denied("cart_unknown", "no such cart in this server"))
        ceiling = _decimal(max_amount)
        if ceiling is None:
            return record(_denied("max_amount_invalid", "not a finite number"))
        if cart["total_minor"] > ceiling * 100:
            return record(_denied("max_amount_exceeded", "the total is above the agent's own max_amount"))

        mandate = self._mandate_for(principal)

        def decide(state: SpendState, now: int) -> Decision:
            if mandate is None:
                return Decision(Outcome.ALLOW)
            payee = cart["payee"] or {}
            request = PaymentRequest(
                agent_jkt=principal["jkt"],
                amount_minor=cart["total_minor"],
                currency=cart["currency"],
                payee_id=payee.get("id"),
                merchant_category=payee.get("category"),
            )
            return evaluate(mandate, request, state, now)

        def resolve(db: sqlite3.Connection, decision: Decision, now: int) -> tuple[Decision, str | None]:
            # Hash the lines again, so the approval is compared with what is in the cart now.
            frozen = approvals.freeze_items(cart["items"])
            facts = approvals.Facts(
                cart_id=cart_id,
                items_hash=approvals.hash_items(frozen),
                amount_minor=cart["total_minor"],
                currency=cart["currency"],
                payee_id=cart["payee"]["id"],  # the policy denies a cart without a payee
                agent_jkt=principal["jkt"],
                mandate_id=mandate.mandate_id,
            )
            return approvals.resolve(
                db,
                facts,
                decision=decision,
                mandate=mandate,
                payee_name=cart["payee"]["name"],
                items_json=frozen,
                ttl_seconds=self._settings.guard_approval_ttl,
                now=now,
            )

        def watch(history: list[Past], now: int) -> dict[str, Any] | None:
            return self._scorer(
                history,
                now=now,
                amount_minor=cart["total_minor"],
                payee_id=(cart["payee"] or {}).get("id"),
                limit=review_limit(mandate),
            )

        mandate_id = mandate.mandate_id if mandate else None
        return self._ledger.settle(
            Payment(cart_id, payer, mandate_id, cart["total_minor"]),
            decide=decide,
            make_receipt=lambda now, approval_id: self._receipt(
                principal, cart, mandate_id, approval_id, decision_id, now
            ),
            resolve=resolve if mandate else None,
            watch=watch if mandate and self._scorer else None,
            record=record,
        )

    def _mandate_for(self, principal: dict[str, Any]) -> Mandate | None:
        """None only when the guard is switched off."""
        if not self._settings.guard_enabled:
            return None
        return find_mandate(
            principal,
            directory=self._settings.guard_mandate_dir,
            trusted_issuers=self._settings.guard_trusted_issuers,
        )

    def _receipt(
        self,
        principal: dict[str, Any],
        cart: dict[str, Any],
        mandate_id: str | None,
        approval_id: str | None,
        decision_id: str,
        now: int,
    ) -> dict[str, Any]:
        payload = {
            "cart_id": cart["cart_id"],
            "payee": cart["payee"],
            "amount": cart["total"],
            "amount_minor": cart["total_minor"],
            "currency": cart["currency"],
            "items_hash": cart["items_hash"],
            "mandate_id": mandate_id,
            "approval_id": approval_id,
            "decision_id": decision_id,  # the line in the audit log
            "authorized_by": {
                "auth": principal.get("auth"),
                "client_id": principal.get("client_id"),
                # In dpop mode this names the exact key that proved possession.
                "jkt": principal.get("jkt"),
                "proof_of_possession": principal.get("auth") == "dpop",
            },
            "authorized_at": now,
        }
        header = {"typ": "receipt+jws", "alg": crypto.JOSE_ALG}
        return {"receipt": payload, "receipt_jws": crypto.jws_sign(header, payload, self._server_key())}


def _denied(code: str, detail: str) -> Settlement:
    return Settlement(Decision(Outcome.DENY, (Reason(code, detail),)))


def _payer(principal: dict[str, Any]) -> str:
    return str(principal.get("jkt") or principal.get("client_id"))


def _decimal(value: Any) -> Decimal | None:
    """The exact number the caller wrote, or None if it is not a finite number."""
    if type(value) not in (int, float):  # `type`, because True is an int
        return None
    number = Decimal(value) if type(value) is int else Decimal(repr(value))
    return number if number.is_finite() else None


def _cart_total_minor(items: list[dict[str, Any]]) -> int:
    total = 0
    for n, item in enumerate(items, start=1):
        price, qty = _decimal(item.get("price")), item.get("qty", 1)
        if price is None or not 0 <= price * 100 <= MAX_CART_MINOR or price * 100 % 1:
            raise ValueError(f"Item {n}: price must be zero or more, in whole cents.")
        if type(qty) is not int or not 1 <= qty <= MAX_CART_MINOR:
            raise ValueError(f"Item {n}: qty must be a whole number, 1 or more.")
        total += int(price * 100) * qty
    if not 0 < total <= MAX_CART_MINOR:
        raise ValueError("The total must be above zero and within the demo limit.")
    return total
