from datetime import UTC, datetime

import pytest

from aaif_ap2_demo.guard.mandate import Mandate
from aaif_ap2_demo.guard.policy import Outcome, PaymentRequest, SpendState, evaluate

NOW = int(datetime(2026, 3, 31, 12, tzinfo=UTC).timestamp())
DAY = 86400
UNUSED = SpendState()


def ts(*args):
    return int(datetime(*args, tzinfo=UTC).timestamp())


def cap(maximum=5000, **over):
    return {"type": "payment.amount_range", "currency": "USD", "max": maximum, **over}


def budget(maximum=10_000, currency="USD"):
    return {"type": "payment.budget", "currency": currency, "max": maximum}


def recur(frequency="ON_DEMAND", **over):
    return {"type": "payment.agent_recurrence", "frequency": frequency, **over}


def payees(*ids):
    return {"type": "payment.allowed_payees", "allowed": [{"id": i, "name": i.upper()} for i in ids]}


def window(**over):
    return {"type": "payment.execution_date", **over}


def approval(above=2000, currency="USD", **over):
    return {"type": "x-aaif-demo.approval_threshold", "currency": currency, "above": above, **over}


def blocked(*codes):
    return {"type": "x-aaif-demo.blocked_categories", "blocked": list(codes)}


def decide(constraints, *, state=UNUSED, now=NOW, exp=NOW + 400 * DAY, **request):
    mandate = Mandate("mandate-1", "user-jkt", "agent-jkt", tuple(constraints), iat=NOW - 60, exp=exp)
    fields = {"agent_jkt": "agent-jkt", "amount_minor": 1000, "currency": "USD", "payee_id": "m1", **request}
    return evaluate(mandate, PaymentRequest(**fields), state, now)


def codes(decision):
    return [r.code for r in decision.reasons]


ALLOW, ASK, DENY = Outcome.ALLOW, Outcome.NEEDS_APPROVAL, Outcome.DENY


@pytest.mark.parametrize(
    ("constraints", "request_fields", "outcome", "expected"),
    [
        # amount_range: both ends are inclusive
        ([cap()], {"amount_minor": 5000}, ALLOW, []),
        ([cap()], {"amount_minor": 5001}, DENY, ["amount_above_max"]),
        ([cap(min=100)], {"amount_minor": 100}, ALLOW, []),
        ([cap(min=100)], {"amount_minor": 99}, DENY, ["amount_below_min"]),
        ([cap()], {"currency": "EUR"}, DENY, ["currency_mismatch"]),
        ([cap()], {"currency": "usd"}, DENY, ["currency_invalid"]),
        # request amounts
        ([cap()], {"amount_minor": 1}, ALLOW, []),
        ([cap()], {"amount_minor": 0}, DENY, ["amount_invalid"]),
        ([cap()], {"amount_minor": -1}, DENY, ["amount_invalid"]),
        ([cap()], {"amount_minor": 10.0}, DENY, ["amount_invalid"]),
        ([cap()], {"amount_minor": True}, DENY, ["amount_invalid"]),
        # payee
        ([cap(), payees("m1", "m2")], {"payee_id": "m2"}, ALLOW, []),
        ([cap(), payees("m1")], {"payee_id": "m2"}, DENY, ["payee_not_allowed"]),
        ([cap(), payees("m1")], {"payee_id": "M1"}, DENY, ["payee_not_allowed"]),
        ([cap()], {"payee_id": None}, DENY, ["payee_missing"]),
        ([cap()], {"payee_id": ""}, DENY, ["payee_missing"]),
        ([cap()], {"payee_id": ["m1"]}, DENY, ["payee_missing"]),
        # agent key
        ([cap()], {"agent_jkt": "thief"}, DENY, ["agent_key_mismatch"]),
        ([cap()], {"agent_jkt": None}, DENY, ["agent_key_mismatch"]),
        # approval threshold: exactly at the threshold needs nobody
        ([cap(), approval()], {"amount_minor": 2000}, ALLOW, []),
        ([cap(), approval()], {"amount_minor": 2001}, ASK, ["approval_required"]),
        ([cap(), approval(currency="EUR")], {}, DENY, ["currency_mismatch"]),
        # merchant category
        ([cap(), blocked("7995")], {"merchant_category": "5942"}, ALLOW, []),
        ([cap(), blocked("7995")], {"merchant_category": "7995"}, DENY, ["merchant_category_blocked"]),
        ([cap(), blocked("7995")], {}, DENY, ["merchant_category_unknown"]),
        ([cap(), blocked("7995")], {"merchant_category": " 7995"}, DENY, ["merchant_category_unknown"]),
        # deny beats needs_approval, and every reason is reported
        ([cap(), approval()], {"amount_minor": 5001}, DENY, ["amount_above_max", "approval_required"]),
        (
            [cap(), payees("m1"), blocked("7995")],
            {"amount_minor": 9000, "payee_id": "bad", "merchant_category": "7995"},
            DENY,
            ["amount_above_max", "payee_not_allowed", "merchant_category_blocked"],
        ),
        # duplicates: every copy applies, so the tightest wins in either order
        ([cap(5000), cap(500)], {}, DENY, ["amount_above_max"]),
        ([cap(500), cap(5000)], {}, DENY, ["amount_above_max"]),
        ([cap(), approval(5000), approval(500)], {}, ASK, ["approval_required"]),
        ([cap(), payees("m1", "m2"), payees("m2", "m3")], {"payee_id": "m2"}, ALLOW, []),
        # conflicts: nothing can satisfy both, so nothing passes
        ([cap(), payees("m1"), payees("m2")], {}, DENY, ["payee_not_allowed"]),
        ([cap(), cap(currency="EUR")], {}, DENY, ["currency_mismatch"]),
        ([cap(), cap(9000, min=6000)], {"amount_minor": 5500}, DENY, ["amount_above_max", "amount_below_min"]),
    ],
)
def test_request_table(constraints, request_fields, outcome, expected):
    decision = decide(constraints, **request_fields)
    assert (decision.outcome, codes(decision)) == (outcome, expected)


@pytest.mark.parametrize(
    ("constraint", "code"),
    [
        ({"type": "payment.brand_new"}, "constraint_unknown"),
        # Real AP2 types that this guard does not enforce.
        ({"type": "payment.reference", "conditional_transaction_id": "x"}, "constraint_unknown"),
        ({"type": "payment.allowed_pisps", "allowed": []}, "constraint_unknown"),
        ({"type": ["payment.budget"]}, "constraint_malformed"),
        ({}, "constraint_malformed"),
        ("payment.budget", "constraint_malformed"),
        ({"type": "payment.amount_range", "currency": "USD"}, "constraint_malformed"),
        (cap(50.0), "constraint_malformed"),
        (cap("5000"), "constraint_malformed"),
        (cap(True), "constraint_malformed"),
        (cap(-1), "constraint_malformed"),
        (cap(10, min=11), "constraint_malformed"),
        (cap(currency="usd"), "constraint_malformed"),
        (cap(max_per_day=1), "constraint_malformed"),  # a limit we would otherwise ignore
        (budget(100.5), "constraint_malformed"),
        (recur("HOURLY"), "constraint_malformed"),
        (recur(max_occurrences=0), "constraint_malformed"),
        (payees(), "constraint_malformed"),
        ({"type": "payment.allowed_payees", "allowed": [{"name": "No id"}]}, "constraint_malformed"),
        (window(not_before="2026-03-31"), "constraint_malformed"),
        (window(not_before="2026-03-31T00:00:00"), "constraint_malformed"),
        (window(not_before="2026-04-02T00:00:00Z", not_after="2026-04-01T00:00:00Z"), "constraint_malformed"),
        (approval(-1), "constraint_malformed"),
        (blocked(), "constraint_malformed"),
        (blocked("gambling"), "constraint_malformed"),
        (blocked("٧٩٩٥"), "constraint_malformed"),
    ],
)
def test_constraints_we_cannot_enforce_deny(constraint, code):
    decision = decide([cap(), budget(), constraint])
    assert decision.outcome is DENY
    assert code in codes(decision)


@pytest.mark.parametrize("constraints", [[], [payees("m1")], [budget()], [cap(), recur()]])
def test_mandate_without_spending_limits_denies(constraints):
    decision = decide(constraints)
    assert decision.outcome is DENY
    assert "limit_missing" in codes(decision)


@pytest.mark.parametrize(
    ("spent", "amount", "expected"),
    [
        (9000, 1000, []),
        (9000, 1001, ["budget_exceeded"]),
        (10_000, 1, ["budget_exceeded"]),
        (0, 10_000, []),
        (0, 10_001, ["amount_above_max", "budget_exceeded"]),
    ],
)
def test_budget_boundary(spent, amount, expected):
    state = SpendState(spent_minor=spent, uses=int(spent > 0), last_used_at=NOW - 1 if spent else None)
    assert codes(decide([cap(10_000), budget(), recur()], state=state, amount_minor=amount)) == expected


def test_budget_currency_mismatch():
    assert codes(decide([cap(), budget(currency="EUR")])) == ["currency_mismatch"]


def test_mandate_without_recurrence_is_single_use():
    assert decide([cap()]).outcome is ALLOW
    assert codes(decide([cap()], state=SpendState(1000, 1, NOW - DAY))) == ["mandate_already_used"]


@pytest.mark.parametrize(("uses", "expected"), [(1, []), (2, ["occurrences_exhausted"])])
def test_max_occurrences_counts_this_payment(uses, expected):
    limits = [cap(), budget(), recur(max_occurrences=2)]
    assert codes(decide(limits, state=SpendState(100, uses, NOW - DAY))) == expected


@pytest.mark.parametrize(
    ("frequency", "last", "due"),
    [
        ("DAILY", ts(2026, 3, 1, 10), ts(2026, 3, 2, 10)),
        ("WEEKLY", ts(2026, 3, 1), ts(2026, 3, 8)),
        ("BIWEEKLY", ts(2026, 3, 1), ts(2026, 3, 15)),
        ("MONTHLY", ts(2026, 1, 31), ts(2026, 2, 28)),
        ("MONTHLY", ts(2025, 12, 5), ts(2026, 1, 5)),
        ("QUARTERLY", ts(2025, 11, 30), ts(2026, 2, 28)),
        ("ANNUALLY", ts(2024, 2, 29), ts(2025, 2, 28)),
        ("ON_DEMAND", ts(2026, 3, 1), ts(2026, 3, 1)),
    ],
)
def test_recurrence_boundary(frequency, last, due):
    limits, state = [cap(), budget(), recur(frequency)], SpendState(100, 1, last)
    assert decide(limits, state=state, now=due).outcome is ALLOW
    if due > last:
        assert codes(decide(limits, state=state, now=due - 1)) == ["recurrence_too_soon"]


@pytest.mark.parametrize(
    ("limits", "expected"),
    [
        ({"not_before": "2026-03-31T12:00:00Z", "not_after": "2026-03-31T12:00:00Z"}, []),
        ({"not_before": "2026-03-31T12:00:01Z"}, ["execution_too_early"]),
        ({"not_after": "2026-03-31T11:59:59Z"}, ["execution_too_late"]),
        ({"not_after": "2026-03-31T13:59:59+02:00"}, ["execution_too_late"]),
        ({}, []),
    ],
)
def test_execution_window(limits, expected):
    assert codes(decide([cap(), window(**limits)])) == expected


@pytest.mark.parametrize(("now", "expected"), [(NOW + 9, []), (NOW + 10, ["mandate_expired"])])
def test_expiry_is_checked_again_at_decision_time(now, expected):
    assert codes(decide([cap()], now=now, exp=NOW + 10)) == expected


def test_missing_spend_state_denies():
    assert codes(decide([cap()], state=None)) == ["spend_state_unavailable"]


@pytest.mark.parametrize(
    "state",
    [
        SpendState(spent_minor=-1),
        SpendState(spent_minor=1.5),
        SpendState(uses=-1),
        SpendState(uses=1, last_used_at=None),
        SpendState(uses=0, last_used_at=NOW),
        SpendState(spent_minor=5),
        SpendState(100, 1, NOW, unapproved=((NOW, 101),)),
        SpendState(100, 1, NOW, unapproved=((NOW, -1),)),
    ],
)
def test_inconsistent_spend_state_denies(state):
    assert "spend_state_invalid" in codes(decide([cap(), budget(), recur()], state=state))


# --- the approval threshold over a period ----------------------------------- #
@pytest.mark.parametrize(
    ("unapproved", "amount", "expected"),
    [
        ((), 2000, []),
        (((NOW - 1, 1500),), 500, []),
        (((NOW - 1, 1500),), 501, ["approval_required"]),
        (((NOW - DAY + 1, 1500),), 501, ["approval_required"]),
        (((NOW - DAY, 1500),), 501, []),  # exactly one period ago no longer counts
        (((NOW + 60, 1500),), 501, ["approval_required"]),  # the clock stepped back
        (((NOW - 2, 900), (NOW - 1, 900)), 201, ["approval_required"]),
    ],
)
def test_the_threshold_covers_unapproved_spending_in_the_period(unapproved, amount, expected):
    # 3000 more was approved, so it is spent but does not count toward the threshold.
    state = SpendState(3000 + sum(a for _, a in unapproved), 1 + len(unapproved), NOW - 1, unapproved)
    limits = [cap(), budget(), recur(), approval(period_seconds=DAY)]
    assert codes(decide(limits, state=state, amount_minor=amount)) == expected


def test_without_a_period_the_threshold_covers_one_payment():
    state = SpendState(1500, 1, NOW - 1, ((NOW - 1, 1500),))
    assert decide([cap(), budget(), recur(), approval()], state=state, amount_minor=2000).outcome is ALLOW


@pytest.mark.parametrize("period", [0, -1, True, 1.5, "86400", None, 31 * DAY + 1])
def test_a_period_that_cannot_be_enforced_denies(period):
    assert codes(decide([cap(), approval(period_seconds=period)])) == ["constraint_malformed"]
