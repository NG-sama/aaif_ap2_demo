"""The toy payment desk behind the MCP tools: a merchant catalog, carts and payment.

Nothing here is real. There is one pretend payer and one pretend settlement
account. Amounts are integer cents inside; the tools show dollars.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from collections.abc import Callable
from decimal import Decimal
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from . import crypto
from .config import Settings
from .guard.enforce import explain, find_mandate, refusal
from .guard.ledger import Ledger, Payment, Settlement
from .guard.mandate import Mandate, MandateError
from .guard.policy import Decision, Outcome, PaymentRequest, SpendState, evaluate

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
    def __init__(self, settings: Settings, receipt_key: Callable[[], ec.EllipticCurvePrivateKey]):
        self._settings = settings
        self._receipt_key = receipt_key
        self._ledger = Ledger(settings.ledger_path)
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
        frozen = json.dumps(items, separators=(",", ":"), sort_keys=True)
        cart = {
            # Random, because the ledger remembers cart ids for ever.
            "cart_id": "cart-" + secrets.token_hex(8),
            "payee": MERCHANTS[payee_id] if payee_id is not None else None,
            "items": json.loads(frozen),
            "total": total_minor / 100,
            "total_minor": total_minor,
            "currency": CURRENCY,
            "items_hash": crypto.b64u_encode(hashlib.sha256(frozen.encode()).digest()),
            "created_at": int(time.time()),
        }
        self._carts[cart["cart_id"]] = cart
        return cart

    def authorize(
        self, principal: dict[str, Any], cart_id: str, max_amount: float
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Pay a cart at most once. Returns (result for the agent, full record for the audit log)."""
        try:
            settlement = self._settle(principal, cart_id, max_amount)
        except MandateError as exc:
            return refusal(exc.code), {**refusal(exc.code), "detail": str(exc)}
        except sqlite3.Error as exc:
            result = refusal("spend_state_unavailable")
            return result, {**result, "detail": str(exc)}
        if isinstance(settlement, dict):
            return settlement, settlement
        if settlement.receipt is None:
            details = [
                {"code": r.code, "constraint": r.constraint, "detail": r.detail} for r in settlement.decision.reasons
            ]
            return explain(settlement.decision), {"outcome": settlement.decision.outcome.value, "reasons": details}
        return settlement.receipt, {**settlement.receipt["receipt"], "repeated": settlement.repeated}

    def _settle(self, principal: dict[str, Any], cart_id: str, max_amount: float) -> Settlement | dict[str, Any]:
        payer = str(principal.get("jkt") or principal.get("client_id"))
        # A retry gets its receipt even if the server restarted or the mandate has ended since.
        if earlier := self._ledger.earlier_settlement(cart_id, payer):
            return earlier
        cart = self._carts.get(cart_id)
        if cart is None:
            return refusal("cart_unknown")
        ceiling = _decimal(max_amount)
        if ceiling is None:
            return refusal("max_amount_invalid")
        if cart["total_minor"] > ceiling * 100:
            return refusal("max_amount_exceeded")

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

        mandate_id = mandate.mandate_id if mandate else None
        return self._ledger.settle(
            Payment(cart_id, payer, mandate_id, cart["total_minor"]),
            decide=decide,
            make_receipt=lambda now: self._receipt(principal, cart, mandate_id, now),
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
        self, principal: dict[str, Any], cart: dict[str, Any], mandate_id: str | None, now: int
    ) -> dict[str, Any]:
        payload = {
            "cart_id": cart["cart_id"],
            "payee": cart["payee"],
            "amount": cart["total"],
            "amount_minor": cart["total_minor"],
            "currency": cart["currency"],
            "items_hash": cart["items_hash"],
            "mandate_id": mandate_id,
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
        return {"receipt": payload, "receipt_jws": crypto.jws_sign(header, payload, self._receipt_key())}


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
