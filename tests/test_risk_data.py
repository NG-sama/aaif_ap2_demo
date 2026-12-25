import sys
from pathlib import Path

import pytest

EVALS = Path(__file__).resolve().parents[1] / "evals"
sys.path.insert(0, str(EVALS))

import risk_data
from risk_data import DAY, known_fraud

from aaif_ap2_demo.guard.mandate import Mandate
from aaif_ap2_demo.guard.policy import Outcome, PaymentRequest, SpendState, evaluate


@pytest.fixture(scope="module")
def payments():
    return risk_data.generate()


def test_the_same_seed_gives_the_same_payments(payments):
    assert risk_data.generate() == payments
    assert risk_data.generate(seed=1, agents=20) != risk_data.generate(seed=2, agents=20)


def test_the_published_summary_is_from_this_code(payments):
    published = risk_data.SUMMARY_PATH.read_text(encoding="utf-8")
    assert published == risk_data.render(payments), "run `uv run python evals/risk_data.py` and commit risk_data.md"


def test_payments_are_in_time_order_and_every_pattern_is_there(payments):
    assert [p.at for p in payments] == sorted(p.at for p in payments)
    assert {p.pattern for p in payments} == {None, *risk_data.PATTERNS}


def test_no_hard_limit_stops_any_payment(payments):
    """Otherwise a score would get credit for fraud that the guard refuses already."""
    for p in payments:
        limits = (
            {"type": "payment.amount_range", "currency": "USD", "max": risk_data.cap(p.above)},
            {"type": "payment.budget", "currency": "USD", "max": 10**9},
            {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"},
            {"type": "x-aaif-demo.approval_threshold", "currency": "USD", "above": p.above},
        )
        mandate = Mandate("m", "user", p.agent, limits, iat=p.at - 1, exp=p.at + 1)
        request = PaymentRequest(p.agent, p.amount_minor, "USD", p.payee_id)
        assert evaluate(mandate, request, SpendState(), p.at).outcome is not Outcome.DENY, p


def test_a_report_is_not_known_before_it_arrives(payments):
    fraud = next(p for p in payments if p.pattern and p.reported_at)
    assert fraud.reported_at > fraud.at
    assert not known_fraud(fraud, fraud.reported_at - 1)
    assert known_fraud(fraud, fraud.reported_at)


def test_recent_fraud_looks_good_because_nobody_reported_it_yet(payments):
    today = payments[-1].at
    recent = [p for p in payments if p.pattern and p.at > today - 7 * DAY]
    old = [p for p in payments if p.pattern and p.at < today - 60 * DAY]
    share = [sum(known_fraud(p, today) for p in group) / len(group) for group in (recent, old)]
    assert share[0] < 0.5
    assert share[1] > 0.8


def test_one_report_covers_a_whole_incident(payments):
    for agent in {p.agent for p in payments if p.pattern}:
        assert len({p.reported_at for p in payments if p.agent == agent and p.pattern}) == 1
