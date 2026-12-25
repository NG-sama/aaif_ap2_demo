"""Connect the policy to a caller: find their mandate, and word a refusal for them."""

from __future__ import annotations

import re
from collections.abc import Collection
from pathlib import Path
from typing import Any

from . import approvals, audit
from .mandate import Mandate, MandateError, verify_mandate
from .policy import APPROVAL_REQUIRED, Decision, Outcome

CALLER_KEY_UNPROVEN = "caller_key_unproven"
MANDATE_MISSING = "mandate_missing"
MANDATE_UNREADABLE = "mandate_unreadable"

# Reasons that depend on the amount, in the order they are shown.
_AMOUNT_REASONS = ("amount_above_max", "budget_exceeded", "amount_below_min")

# Text for the agent. It never holds a number from the mandate or the ledger.
_MESSAGES = {
    CALLER_KEY_UNPROVEN: "Payments need a proven key. A static bearer key cannot be tied to a mandate.",
    MANDATE_MISSING: "The user has not signed a mandate for this key.",
    "mandate_expired": "The user's mandate has expired.",
    "mandate_already_used": "The user's mandate allowed one payment and it has been used.",
    "amount_above_max": "The cart is above the user's limit for one payment.",
    "amount_below_min": "The cart is below the user's minimum for one payment.",
    "budget_exceeded": "The cart does not fit in the user's total budget.",
    "occurrences_exhausted": "The mandate has been used as often as the user allowed.",
    "recurrence_too_soon": "It is too soon to use this mandate again.",
    "payee_missing": "The cart names no payee.",
    "payee_not_allowed": "The user has not allowed this payee.",
    "merchant_category_blocked": "The user has blocked this kind of merchant.",
    "currency_mismatch": "The mandate is for a different currency.",
    APPROVAL_REQUIRED: "This payment needs a person to approve it. No money has moved.",
    approvals.DENIED: "A person denied this payment. Do not ask again for the same thing.",
    approvals.INVALID: "The approval does not match this payment, so it was not used.",
    approvals.QUEUE_FULL: "Too many payments already wait for a person. This one was not added.",
    "spend_state_unavailable": "The payment ledger is unavailable. No new payment was confirmed.",
    audit.UNAVAILABLE: "The decision could not be recorded. No new payment was confirmed.",
    "cart_unknown": "There is no such cart.",
    "cart_invalid": "The cart is not valid.",
    "cart_already_paid": "This cart has already been paid by another caller.",
    "payee_unknown": "The payee is not in the merchant catalog.",
    "max_amount_invalid": "max_amount must be a finite number.",
    "max_amount_exceeded": "The cart total is above the max_amount in this call.",
}


def is_thumbprint(value: Any) -> bool:
    """A SHA-256 thumbprint is 43 base64url characters, so it is also a safe file name."""
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", value) is not None


def mandate_path(directory: Path, agent_jkt: str) -> Path:
    return directory / f"{agent_jkt}.jws"


def find_mandate(principal: dict[str, Any], *, directory: Path, trusted_issuers: Collection[str]) -> Mandate:
    """The verified mandate for the key this caller proved, or ``MandateError``.

    The caller never names a mandate. The file name only locates it: the signed
    ``cnf`` decides which key it is for.
    """
    jkt = principal.get("jkt")
    if principal.get("auth") != "dpop" or not is_thumbprint(jkt):
        raise MandateError(CALLER_KEY_UNPROVEN, "the caller proved no key")
    try:
        token = mandate_path(directory, jkt).read_text(encoding="ascii").strip()
    except FileNotFoundError as exc:
        raise MandateError(MANDATE_MISSING, "no mandate file for this key") from exc
    except (OSError, UnicodeError) as exc:
        raise MandateError(MANDATE_UNREADABLE, "the mandate file cannot be read") from exc
    return verify_mandate(token, trusted_issuers=trusted_issuers)


_STATUS_MESSAGES = {
    "paid": "This cart is paid. Call authorize_payment again to get the receipt.",
    "pending": "Waiting for a person. No money has moved.",
    "approved": "A person approved this. Call authorize_payment to pay; every limit is checked again.",
    "denied": "A person denied this payment.",
    "expired": "The request or its approval ran out. Call authorize_payment to ask again.",
    "not_requested": "No approval was requested by this key for this cart.",
}


def status_result(cart_id: str, status: str, request: approvals.ApprovalRequest | None = None) -> dict[str, Any]:
    result = {"cart_id": cart_id, "status": status, "message": _STATUS_MESSAGES[status]}
    if request is not None:
        result |= {"approval_id": request.approval_id, "expires_at": request.expires_at}
    return result


def refusal(*codes: str, detail: str | None = None) -> dict[str, Any]:
    """A structured "no". ``detail`` may only repeat what the agent itself sent."""
    message = " ".join(dict.fromkeys(_MESSAGES.get(c, "The user's mandate does not allow this.") for c in codes))
    return {
        "outcome": Outcome.DENY.value,
        "reasons": list(codes),
        "message": f"{message} {detail}" if detail else message,
    }


def explain(decision: Decision, approval_id: str | None = None) -> dict[str, Any]:
    """What the agent may see of a decision that did not pay.

    ``Reason.detail`` holds limits and totals, so it goes to the audit log only.
    If something else already refuses the cart, the amount reasons are left out.
    Otherwise a cart at a blocked payee could test amounts without ever paying.
    """
    codes = list(dict.fromkeys(r.code for r in decision.reasons))
    if decision.outcome is Outcome.NEEDS_APPROVAL:
        return {**refusal(*codes), "outcome": decision.outcome.value, "status": "pending", "approval_id": approval_id}
    other = [c for c in codes if c not in _AMOUNT_REASONS and c != APPROVAL_REQUIRED]
    amount = [c for c in _AMOUNT_REASONS if c in codes]
    return refusal(*(other or amount[:1]))
