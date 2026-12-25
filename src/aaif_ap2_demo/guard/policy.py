"""The policy decision: a pure function of mandate, request, spend state and time.

No storage, no clock, no transport. Every limit must hold, so duplicates tighten
each other and conflicts deny. Anything this module does not fully understand
denies too, because ignoring part of a limit would widen what the user signed.

All money is integer minor units. In AP2 v0.2 that is also the unit of
``payment.amount_range``. AP2's ``payment.budget`` is different: its schema allows
any number and its Python SDK multiplies by 100. Here a budget is minor units too.
"""

from __future__ import annotations

import calendar
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from .mandate import EXPIRED, Mandate

AMOUNT_RANGE = "payment.amount_range"
BUDGET = "payment.budget"
AGENT_RECURRENCE = "payment.agent_recurrence"
ALLOWED_PAYEES = "payment.allowed_payees"
EXECUTION_DATE = "payment.execution_date"
# Not AP2. The prefix keeps these from being mistaken for, or colliding with, AP2 types.
APPROVAL_THRESHOLD = "x-aaif-demo.approval_threshold"
BLOCKED_CATEGORIES = "x-aaif-demo.blocked_categories"

_DAYS = {"ON_DEMAND": 0, "DAILY": 1, "WEEKLY": 7, "BIWEEKLY": 14}
_MONTHS = {"MONTHLY": 1, "QUARTERLY": 3, "ANNUALLY": 12}
FREQUENCIES = (*_DAYS, *_MONTHS)
# The ledger reads this far back for the approval threshold, so no mandate may ask for more.
MAX_APPROVAL_PERIOD_SECONDS = 31 * 24 * 60 * 60

APPROVAL_REQUIRED = "approval_required"


class Outcome(StrEnum):
    ALLOW = "allow"
    NEEDS_APPROVAL = "needs_approval"
    DENY = "deny"


@dataclass(frozen=True)
class PaymentRequest:
    """One payment, as the server sees it.

    ``agent_jkt`` must come from the verified DPoP proof. Payee and category must
    come from the server's own cart and merchant records: a category supplied by
    the agent would let the agent choose how it is judged.
    """

    agent_jkt: str
    amount_minor: int
    currency: str
    payee_id: str | None
    merchant_category: str | None = None  # ISO 18245 code, four digits


@dataclass(frozen=True)
class SpendState:
    """What this mandate has already been used for, not counting this request."""

    spent_minor: int = 0
    uses: int = 0
    last_used_at: int | None = None
    # (paid at, amount) of the payments that no person approved, for MAX_APPROVAL_PERIOD_SECONDS back.
    unapproved: tuple[tuple[int, int], ...] = ()


@dataclass(frozen=True)
class Reason:
    code: str  # stable, for machines
    detail: str  # for people, may change
    constraint: str | None = None


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    reasons: tuple[Reason, ...] = ()


def evaluate(mandate: Mandate, request: PaymentRequest, spend_state: SpendState | None, now: int) -> Decision:
    """Decide one payment. ``spend_state=None`` means it could not be read, and denies."""
    reasons = [*_check_basics(mandate, request, spend_state, now), *constraint_errors(mandate.constraints)]
    # Comparing against a bad amount, currency or state would crash or mislead.
    amount_ok = _is_amount(request.amount_minor) and request.amount_minor > 0 and _is_currency(request.currency)
    state = spend_state if _state_is_valid(spend_state) else None
    for constraint in mandate.constraints:
        if _constraint_error(constraint) is None:
            kind = constraint["type"]
            if (kind in _NEEDS_AMOUNT and not amount_ok) or (kind in _NEEDS_STATE and state is None):
                continue  # already denied above
            checks = _CHECKS[kind](constraint, request, state, now)
            reasons.extend(Reason(code, detail, kind) for code, detail in checks)

    if any(r.code != APPROVAL_REQUIRED for r in reasons):
        outcome = Outcome.DENY
    else:
        outcome = Outcome.NEEDS_APPROVAL if reasons else Outcome.ALLOW
    return Decision(outcome, tuple(reasons))


def constraint_errors(constraints: Sequence[Any]) -> list[Reason]:
    """Why these limits cannot be enforced. Empty means they can."""
    reasons = [error for c in constraints if (error := _constraint_error(c))]
    kinds = {c["type"] for c in constraints if _constraint_error(c) is None}
    if AMOUNT_RANGE not in kinds:
        reasons.append(Reason("limit_missing", "a mandate needs a cap per payment", AMOUNT_RANGE))
    if AGENT_RECURRENCE in kinds and BUDGET not in kinds:
        reasons.append(Reason("limit_missing", "a reusable mandate needs a total budget", BUDGET))
    return reasons


def review_limit(mandate: Mandate) -> int:
    """The amount above which a person is asked, or the cap if the user set no threshold. 0 if neither is usable."""
    usable = [c for c in mandate.constraints if _constraint_error(c) is None]
    for kind, name in ((APPROVAL_THRESHOLD, "above"), (AMOUNT_RANGE, "max")):
        if values := [c[name] for c in usable if c["type"] == kind]:
            return min(values)
    return 0


def _check_basics(mandate: Mandate, request: PaymentRequest, state: SpendState | None, now: int) -> Iterator[Reason]:
    # Verified earlier, but a payment can wait for approval past the expiry.
    if now >= mandate.exp:
        yield Reason(EXPIRED, "the mandate has expired")
    if request.agent_jkt != mandate.agent_jkt:
        yield Reason("agent_key_mismatch", "the mandate names a different agent key")
    if not _is_amount(request.amount_minor) or request.amount_minor == 0:
        yield Reason("amount_invalid", "amount must be a positive integer in minor units")
    if not _is_currency(request.currency):
        yield Reason("currency_invalid", "currency must be three capital letters")
    if not _is_text(request.payee_id):
        yield Reason("payee_missing", "the payment names no payee")
    if state is None:
        yield Reason("spend_state_unavailable", "earlier spending could not be read")
    elif not _state_is_valid(state):
        yield Reason("spend_state_invalid", "earlier spending is inconsistent")
    elif state.uses and not any(isinstance(c, dict) and c.get("type") == AGENT_RECURRENCE for c in mandate.constraints):
        yield Reason("mandate_already_used", "without agent_recurrence a mandate pays once")


# --------------------------------------------------------------------------- #
# Shape: is this constraint one we can enforce completely?
# --------------------------------------------------------------------------- #
def _is_text(value: Any) -> bool:
    return isinstance(value, str) and value != ""


def _is_amount(value: Any) -> bool:
    return type(value) is int and value >= 0  # `type is`, because True is an int


def _is_currency(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[A-Z]{3}", value) is not None


def _is_category(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9]{4}", value) is not None


def _is_payee_list(value: Any) -> bool:
    return isinstance(value, list) and value != [] and all(isinstance(p, dict) and _is_text(p.get("id")) for p in value)


def _is_category_list(value: Any) -> bool:
    return isinstance(value, list) and value != [] and all(map(_is_category, value))


def _is_timestamp(value: Any) -> bool:
    try:
        return datetime.fromisoformat(value).tzinfo is not None
    except (TypeError, ValueError):
        return False


def _is_period(value: Any) -> bool:
    return _is_amount(value) and 0 < value <= MAX_APPROVAL_PERIOD_SECONDS


def _state_is_valid(state: SpendState | None) -> bool:
    if state is None or not _is_amount(state.spent_minor) or not _is_amount(state.uses):
        return False
    if not all(_is_amount(at) and _is_amount(amount) for at, amount in state.unapproved):
        return False
    if sum(amount for _, amount in state.unapproved) > state.spent_minor:
        return False
    if state.uses == 0:
        return state.last_used_at is None and state.spent_minor == 0
    return _is_amount(state.last_used_at)


# type -> (required fields, optional fields), each with its validator
_Fields = dict[str, Callable[[Any], bool]]
_SHAPES: dict[str, tuple[_Fields, _Fields]] = {
    AMOUNT_RANGE: ({"currency": _is_currency, "max": _is_amount}, {"min": _is_amount}),
    BUDGET: ({"currency": _is_currency, "max": _is_amount}, {}),
    AGENT_RECURRENCE: (
        {"frequency": lambda v: v in FREQUENCIES},
        {"max_occurrences": lambda v: _is_amount(v) and v > 0},
    ),
    ALLOWED_PAYEES: ({"allowed": _is_payee_list}, {}),
    EXECUTION_DATE: ({}, {"not_before": _is_timestamp, "not_after": _is_timestamp}),
    APPROVAL_THRESHOLD: ({"currency": _is_currency, "above": _is_amount}, {"period_seconds": _is_period}),
    BLOCKED_CATEGORIES: ({"blocked": _is_category_list}, {}),
}


def _constraint_error(constraint: Any) -> Reason | None:
    kind = constraint.get("type") if isinstance(constraint, dict) else None
    if not isinstance(kind, str):
        return Reason("constraint_malformed", "a constraint needs a type")
    if kind not in _SHAPES:
        return Reason("constraint_unknown", "this guard does not enforce that type", kind)

    required, optional = _SHAPES[kind]
    fields = {k: v for k, v in constraint.items() if k != "type"}
    known = required | optional
    problems = [f"missing {k}" for k in required if k not in fields]
    problems += [f"unknown field {k}" for k in fields if k not in known]
    problems += [f"bad {k}" for k, v in fields.items() if k in known and not known[k](v)]
    if not problems:
        if kind == AMOUNT_RANGE and fields.get("min", 0) > fields["max"]:
            problems.append("min is above max")
        if kind == EXECUTION_DATE and len(fields) == 2:
            start, end = (datetime.fromisoformat(fields[k]) for k in ("not_before", "not_after"))
            if start > end:
                problems.append("not_before is after not_after")
    return Reason("constraint_malformed", "; ".join(problems), kind) if problems else None


# --------------------------------------------------------------------------- #
# Checks: each yields (code, detail) for every way the request fails
# --------------------------------------------------------------------------- #
_Failures = Iterator[tuple[str, str]]


def _wrong_currency(c: dict, req: PaymentRequest) -> _Failures:
    if req.currency != c["currency"]:
        yield "currency_mismatch", f"limit is in {c['currency']}, payment is in {req.currency}"


def _check_amount_range(c: dict, req: PaymentRequest, state: SpendState | None, now: int) -> _Failures:
    yield from _wrong_currency(c, req)
    if req.currency == c["currency"]:
        if req.amount_minor > c["max"]:
            yield "amount_above_max", f"{req.amount_minor} is above {c['max']}"
        if req.amount_minor < c.get("min", 0):
            yield "amount_below_min", f"{req.amount_minor} is below {c['min']}"


def _check_budget(c: dict, req: PaymentRequest, state: SpendState, now: int) -> _Failures:
    # spent_minor needs no currency of its own: this check pins every payment to one.
    yield from _wrong_currency(c, req)
    if req.currency == c["currency"] and state.spent_minor + req.amount_minor > c["max"]:
        yield "budget_exceeded", f"{state.spent_minor} spent plus {req.amount_minor} is above {c['max']}"


def _check_recurrence(c: dict, req: PaymentRequest, state: SpendState, now: int) -> _Failures:
    if "max_occurrences" in c and state.uses >= c["max_occurrences"]:
        yield "occurrences_exhausted", f"already used {state.uses} of {c['max_occurrences']} times"
    if state.last_used_at is not None and c["frequency"] != "ON_DEMAND":
        due = _next_due(state.last_used_at, c["frequency"])
        if now < due.timestamp():
            yield "recurrence_too_soon", f"{c['frequency']} mandate is next usable at {due.isoformat()}"


def _next_due(last_used_at: int, frequency: str) -> datetime:
    last = datetime.fromtimestamp(last_used_at, UTC)
    if frequency in _DAYS:
        return last + timedelta(days=_DAYS[frequency])
    years, month0 = divmod(last.month - 1 + _MONTHS[frequency], 12)
    year, month = last.year + years, month0 + 1
    # 31 January plus one month is the last day of February.
    return last.replace(year=year, month=month, day=min(last.day, calendar.monthrange(year, month)[1]))


def _check_payees(c: dict, req: PaymentRequest, state: SpendState | None, now: int) -> _Failures:
    # Only the id identifies a merchant. Names are display text and can be copied.
    if _is_text(req.payee_id) and req.payee_id not in {p["id"] for p in c["allowed"]}:
        yield "payee_not_allowed", f"payee {req.payee_id!r} is not on the list"


def _check_execution_date(c: dict, req: PaymentRequest, state: SpendState | None, now: int) -> _Failures:
    # AP2: a payment without execution_date executes immediately. All of ours do.
    at = datetime.fromtimestamp(now, UTC)
    if "not_before" in c and at < datetime.fromisoformat(c["not_before"]):
        yield "execution_too_early", f"not before {c['not_before']}"
    if "not_after" in c and at > datetime.fromisoformat(c["not_after"]):
        yield "execution_too_late", f"not after {c['not_after']}"


def _check_approval(c: dict, req: PaymentRequest, state: SpendState, now: int) -> _Failures:
    yield from _wrong_currency(c, req)
    if req.currency != c["currency"]:
        return
    if req.amount_minor > c["above"]:
        yield APPROVAL_REQUIRED, f"{req.amount_minor} is above {c['above']}"
    elif period := c.get("period_seconds"):
        # Only what nobody has looked at. An approved payment does not use up the threshold.
        # A payment dated in the future (the clock stepped back) still counts.
        unseen = sum(amount for at, amount in state.unapproved if at > now - period)
        if unseen + req.amount_minor > c["above"]:
            yield (
                APPROVAL_REQUIRED,
                f"{unseen} paid without approval in the last {period} s plus {req.amount_minor} is above {c['above']}",
            )


def _check_categories(c: dict, req: PaymentRequest, state: SpendState | None, now: int) -> _Failures:
    if not _is_category(req.merchant_category):
        yield "merchant_category_unknown", "the merchant has no valid category code"
    elif req.merchant_category in c["blocked"]:
        yield "merchant_category_blocked", f"category {req.merchant_category} is blocked"


_CHECKS: dict[str, Callable[..., _Failures]] = {
    AMOUNT_RANGE: _check_amount_range,
    BUDGET: _check_budget,
    AGENT_RECURRENCE: _check_recurrence,
    ALLOWED_PAYEES: _check_payees,
    EXECUTION_DATE: _check_execution_date,
    APPROVAL_THRESHOLD: _check_approval,
    BLOCKED_CATEGORIES: _check_categories,
}
_NEEDS_AMOUNT = {AMOUNT_RANGE, BUDGET, APPROVAL_THRESHOLD}
_NEEDS_STATE = {BUDGET, AGENT_RECURRENCE, APPROVAL_THRESHOLD}
