import json
import sqlite3
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from aaif_ap2_demo import crypto
from aaif_ap2_demo.config import Settings
from aaif_ap2_demo.guard import ledger, risk
from aaif_ap2_demo.guard.enforce import mandate_path
from aaif_ap2_demo.guard.mandate import create_mandate
from aaif_ap2_demo.guard.risk import FEATURES, Past, ShadowScorer, features
from aaif_ap2_demo.payments import PaymentDesk

EVALS = Path(__file__).resolve().parents[1] / "evals"
sys.path.insert(0, str(EVALS))

import risk_data
import risk_eval

NOW, HOUR, DAY = 1_770_000_000, 3600, 86400
USER, AGENT, SERVER = (crypto.generate_ec_keypair() for _ in range(3))
LIMITS = [
    {"type": "payment.amount_range", "currency": "USD", "max": 50_00},
    {"type": "payment.budget", "currency": "USD", "max": 500_00},
    {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"},
    {"type": "x-aaif-demo.approval_threshold", "currency": "USD", "above": 20_00},
]


# --- features --------------------------------------------------------------- #
def named(history, amount=1000, payee="m1", limit=2000):
    values = features(history, now=NOW, amount_minor=amount, payee_id=payee, limit=limit)
    return dict(zip(FEATURES, values, strict=True))


def test_features_of_a_burst_at_a_new_shop():
    old = [Past(NOW - n * DAY, 500, "m1") for n in (30, 20, 10)]
    got = named([*old, Past(NOW - 60, 1000, "m2")], payee="m2")
    assert got["payee_is_new"] == 1  # the payment a minute ago does not make the shop familiar
    assert got["day_spend_to_limit"] == 0.5
    assert got["same_payment_today"] > 0
    assert got["same_payment_before"] == got["short_history"] == 0


def test_a_subscription_is_a_familiar_payment():
    got = named([Past(NOW - n * 7 * DAY, 1000, "m1") for n in (3, 2, 1)])
    assert (got["same_payment_before"], got["payee_is_new"], got["amount_to_usual"]) == (1, 0, 0)


@pytest.mark.parametrize("history", [[], [Past(NOW - DAY, 1, None)]])
def test_a_short_history_has_no_usual_amount(history):
    got = named(history, amount=10**12, limit=0)
    assert (got["short_history"], got["amount_to_usual"], got["amount_to_limit"]) == (1, 0, 3)


# --- the server ------------------------------------------------------------- #
@pytest.fixture
def settings(tmp_path):
    jkt = crypto.key_thumbprint(AGENT)
    settings = Settings(
        guard_enabled=True,
        guard_trusted_issuers=(crypto.key_thumbprint(USER),),
        guard_mandate_dir=tmp_path / "mandates",
        ledger_path=tmp_path / "ledger.db",
        audit_log_path=tmp_path / "audit.log",
        risk_shadow=True,
    )
    settings.guard_mandate_dir.mkdir()
    token = create_mandate(user_key=USER, agent_jkt=jkt, constraints=LIMITS, ttl_seconds=600)
    mandate_path(settings.guard_mandate_dir, jkt).write_text(token)
    return settings


def pay(desk, price):
    cart = desk.create_cart([{"sku": "x", "price": price}], "m1")
    return desk.authorize({"auth": "dpop", "client_id": "a", "jkt": crypto.key_thumbprint(AGENT)}, cart["cart_id"], 999)


def records(settings):
    lines = settings.audit_log_path.read_text().splitlines()
    return [r for r in map(json.loads, lines) if r["tool"] == "authorize_payment"]


def test_the_score_is_in_the_log_and_not_in_the_answer(settings):
    desk = PaymentDesk(settings, lambda: SERVER)
    answers = [pay(desk, 10), pay(desk, 30), pay(desk, 60)]
    assert ["receipt" in a or a["outcome"] for a in answers] == [True, "needs_approval", "deny"]
    for record in records(settings):
        assert record["risk"]["model"] == risk_eval.MODEL_ID
        assert 0 <= record["risk"]["score"] <= risk.SCALE
    assert "risk" not in json.dumps(answers) and "score" not in json.dumps(answers)


def test_it_is_off_by_default(settings):
    assert Settings().risk_shadow is False
    pay(PaymentDesk(replace(settings, risk_shadow=False), lambda: SERVER), 10)
    assert records(settings)[0]["risk"] is None


def broken_history(*args):
    raise sqlite3.OperationalError("broken")


def broken_features(*args, **kwargs):
    raise ZeroDivisionError


@pytest.mark.parametrize(
    ("module", "name", "broken"), [(ledger, "_history", broken_history), (risk, "features", broken_features)]
)
def test_a_broken_score_does_not_stop_a_payment(settings, monkeypatch, module, name, broken):
    monkeypatch.setattr(module, name, broken)
    assert "receipt" in pay(PaymentDesk(settings, lambda: SERVER), 10)
    assert records(settings)[0]["risk"] is None


@pytest.mark.parametrize("content", ["", "{}", '{"features": ["other"]}'])
def test_a_bad_model_file_gives_no_score(tmp_path, content):
    path = tmp_path / "model.json"
    path.write_text(content)
    assert ShadowScorer(path)([], now=NOW, amount_minor=1, payee_id="m1", limit=1) is None


def test_the_highest_score_still_changes_nothing(settings, monkeypatch):
    monkeypatch.setattr(risk.Model, "score", lambda self, values: risk.SCALE)
    assert "receipt" in pay(PaymentDesk(settings, lambda: SERVER), 10)
    assert records(settings)[0]["risk"]["score"] == risk.SCALE


def test_the_ledger_gives_the_history_that_training_used(settings):
    desk = PaymentDesk(settings, lambda: SERVER)
    for price in (5, 6, 7):
        pay(desk, price)
    with sqlite3.connect(settings.ledger_path) as db:
        got = ledger._history(db, crypto.key_thumbprint(AGENT), int(time.time()))
    db.close()
    assert [(p.amount_minor, p.payee_id) for p in got] == [(500, "m1"), (600, "m1"), (700, "m1")]


# --- training --------------------------------------------------------------- #
@pytest.fixture(scope="module")
def rows():
    return risk_eval.replay(risk_data.generate())


def test_the_model_file_is_what_training_gives(rows):
    trained, stored = risk_eval.train(rows), risk.load_model()
    for name in ("mean", "scale", "weights"):
        assert getattr(trained, name) == pytest.approx(getattr(stored, name), abs=1e-3)
    assert trained.bias == pytest.approx(stored.bias, abs=1e-3)


def test_training_and_cut_offs_never_see_the_truth_or_a_late_report(rows):
    def as_known(payment):
        late = payment.reported_at is not None and payment.reported_at > risk_eval.TODAY
        return replace(payment, pattern=None, reported_at=None if late else payment.reported_at)

    blind = [replace(r, payment=as_known(r.payment)) for r in rows]
    model = risk_eval.train(rows)
    assert risk_eval.train(blind) == model
    window = (risk_eval.TRAIN, risk_eval.CHOOSE)
    seen, hidden = risk_eval.between(rows, *window), risk_eval.between(blind, *window)
    assert risk_eval.choose(seen, model, 0.01) == risk_eval.choose(hidden, model, 0.01)
