import json

import pytest

from aaif_ap2_demo import cli, crypto
from aaif_ap2_demo.config import Settings
from aaif_ap2_demo.guard.enforce import explain, mandate_path
from aaif_ap2_demo.guard.mandate import create_mandate
from aaif_ap2_demo.guard.policy import Decision, Outcome, Reason
from aaif_ap2_demo.payments import MAX_CART_MINOR, PaymentDesk

USER, AGENT, OTHER, RECEIPT_KEY = (crypto.generate_ec_keypair() for _ in range(4))
AGENT_JKT, OTHER_JKT = crypto.key_thumbprint(AGENT), crypto.key_thumbprint(OTHER)
CAP = {"type": "payment.amount_range", "currency": "USD", "max": 50_00}
REUSABLE = [
    {"type": "payment.budget", "currency": "USD", "max": 80_00},
    {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"},
]
PAYEES = {"type": "payment.allowed_payees", "allowed": [{"id": "m1", "name": "Demo Books"}]}
APPROVAL = {"type": "x-aaif-demo.approval_threshold", "currency": "USD", "above": 40_00}
NO_CASINO = {"type": "x-aaif-demo.blocked_categories", "blocked": ["7995"]}


def dpop(jkt=AGENT_JKT):
    return {"auth": "dpop", "client_id": "toy-agent", "jkt": jkt}


BEARER = {"auth": "bearer", "client_id": "static"}


@pytest.fixture
def settings(tmp_path):
    return Settings(
        guard_enabled=True,
        guard_trusted_issuers=(crypto.key_thumbprint(USER),),
        guard_mandate_dir=tmp_path / "mandates",
        ledger_path=tmp_path / "ledger.db",
        audit_log_path=tmp_path / "audit.log",
    )


@pytest.fixture
def desk(settings):
    return new_desk(settings)


def new_desk(settings):
    return PaymentDesk(settings, lambda: RECEIPT_KEY)


def last_record(settings):
    return json.loads(settings.audit_log_path.read_text().splitlines()[-1])


def install(settings, *constraints, key=USER, agent_jkt=AGENT_JKT, filed_as=AGENT_JKT, now=None):
    token = create_mandate(user_key=key, agent_jkt=agent_jkt, constraints=constraints, ttl_seconds=600, now=now)
    settings.guard_mandate_dir.mkdir(exist_ok=True)
    mandate_path(settings.guard_mandate_dir, filed_as).write_text(token)


def cart(desk, price=10, payee_id="m1", **item):
    return desk.create_cart([{"sku": "x", "price": price, **item}], payee_id)["cart_id"]


def pay(desk, price=10, payee_id="m1", principal=None):
    return desk.authorize(principal or dpop(), cart(desk, price, payee_id), 10**9)


def assert_refused(result, *codes, desk):
    assert result["outcome"] == "deny"
    assert result["reasons"] == list(codes)
    assert desk.balance("acct-alice") == 250.0


# --- the guard ------------------------------------------------------------- #
def test_a_payment_inside_the_mandate_is_paid_and_the_receipt_verifies(settings, desk):
    install(settings, CAP, PAYEES)
    result = pay(desk, 50)
    _, payload = crypto.jws_verify(result["receipt_jws"], RECEIPT_KEY.public_key())
    assert payload == result["receipt"]
    assert (payload["amount_minor"], payload["payee"]["id"]) == (50_00, "m1")
    assert payload["mandate_id"] and payload["authorized_by"]["jkt"] == AGENT_JKT
    assert (desk.balance("acct-alice"), desk.balance("acct-merchant")) == (200.0, 50.0)


@pytest.mark.parametrize(
    ("price", "payee_id", "code"),
    [
        (50.01, "m1", "amount_above_max"),
        (10, "m2", "payee_not_allowed"),
        (10, "m3", "merchant_category_blocked"),
        (10, None, "payee_missing"),
    ],
)
def test_limits_are_enforced(settings, desk, price, payee_id, code):
    install(settings, CAP, {**PAYEES, "allowed": [*PAYEES["allowed"], {"id": "m3", "name": "x"}]}, NO_CASINO)
    result = pay(desk, price, payee_id)
    assert code in result["reasons"]
    assert_refused(result, *result["reasons"], desk=desk)


def test_budget_holds_across_carts_and_a_restart(settings, desk):
    install(settings, CAP, *REUSABLE)
    assert "receipt" in pay(desk, 50)
    restarted = new_desk(settings)
    assert pay(restarted, 30.01)["reasons"] == ["budget_exceeded"]
    assert "receipt" in pay(restarted, 30)


def test_above_the_threshold_is_pending_and_moves_no_money(settings, desk):
    install(settings, CAP, APPROVAL)
    result = pay(desk, 45)
    assert (result["outcome"], result["status"]) == ("needs_approval", "pending")
    assert result["reasons"] == ["approval_required"]
    assert desk.balance("acct-alice") == 250.0


def test_bearer_mode_cannot_pay_while_the_guard_is_on(settings, desk):
    install(settings, CAP)
    assert_refused(pay(desk, principal=BEARER), "caller_key_unproven", desk=desk)
    # A thumbprint without a proof is only a claim.
    assert_refused(pay(desk, principal={**BEARER, "jkt": AGENT_JKT}), "caller_key_unproven", desk=desk)


def test_the_proven_key_selects_the_mandate(settings, desk):
    assert_refused(pay(desk), "mandate_missing", desk=desk)
    install(settings, CAP)
    assert_refused(pay(desk, principal=dpop(OTHER_JKT)), "mandate_missing", desk=desk)
    # Filing the agent's mandate under another key does not transfer it.
    install(settings, CAP, filed_as=OTHER_JKT)
    assert_refused(pay(desk, principal=dpop(OTHER_JKT)), "agent_key_mismatch", desk=desk)


@pytest.mark.parametrize("jkt", ["../mandates/x", "", None, AGENT_JKT + "\n"])
def test_a_jkt_that_is_not_a_thumbprint_reaches_no_file(settings, desk, jkt):
    assert_refused(pay(desk, principal=dpop(jkt)), "caller_key_unproven", desk=desk)


def test_bad_mandates_are_refused(settings, desk):
    install(settings, CAP, key=OTHER)
    assert_refused(pay(desk), "mandate_untrusted_issuer", desk=desk)
    install(settings, CAP, now=1_000_000)
    assert_refused(pay(desk), "mandate_expired", desk=desk)
    install(settings, CAP, {"type": "payment.new"})
    assert_refused(pay(desk), "constraint_unknown", desk=desk)
    mandate_path(settings.guard_mandate_dir, AGENT_JKT).write_bytes(b"\xff\xfe")
    assert_refused(pay(desk), "mandate_unreadable", desk=desk)


def test_no_trusted_issuer_means_no_payment(settings):
    settings.guard_trusted_issuers = ()
    desk = new_desk(settings)
    install(settings, CAP)
    assert_refused(pay(desk), "mandate_untrusted_issuer", desk=desk)


def test_a_storage_failure_refuses(settings, desk):
    install(settings, CAP)
    settings.ledger_path.write_bytes(b"not a database, and long enough to be read as one" * 100)
    result = pay(desk)
    assert (result["outcome"], result["reasons"]) == ("deny", ["spend_state_unavailable"])


# --- what the agent is told ------------------------------------------------ #
def test_refusals_hold_no_limits_but_the_audit_record_does(settings, desk):
    install(settings, CAP, *REUSABLE)
    pay(desk, 50)
    result = desk.authorize(dpop(), cart(desk, 49), 100)
    assert result["reasons"] == ["budget_exceeded"]
    assert not any(ch.isdigit() for ch in json.dumps(result))
    assert "5000 spent plus 4900 is above 8000" in last_record(settings)["reasons"][0]["detail"]


@pytest.mark.parametrize(
    ("codes", "shown"),
    [
        (["amount_above_max", "budget_exceeded", "approval_required"], ["amount_above_max"]),
        (["amount_above_max", "payee_not_allowed", "approval_required"], ["payee_not_allowed"]),
    ],
)
def test_amount_reasons_are_not_a_free_probe(codes, shown):
    assert explain(Decision(Outcome.DENY, tuple(Reason(c, "") for c in codes)))["reasons"] == shown


# --- paying once ----------------------------------------------------------- #
@pytest.mark.parametrize("guard_enabled", [True, False])
def test_a_retry_returns_the_original_receipt(settings, guard_enabled):
    settings.guard_enabled = guard_enabled
    desk = new_desk(settings)
    install(settings, CAP)  # pays once, so a second real payment would be refused
    cart_id = cart(desk, 10)
    first = desk.authorize(dpop(), cart_id, 50)
    mandate_path(settings.guard_mandate_dir, AGENT_JKT).unlink()

    again = new_desk(settings).authorize(dpop(), cart_id, 50)
    assert "receipt" in first and again == first
    assert last_record(settings)["repeated"] is True
    assert desk.balance("acct-alice") == 240.0

    stranger = desk.authorize(dpop(OTHER_JKT), cart_id, 50)
    assert stranger["reasons"] == ["cart_already_paid"] and "receipt" not in stranger


# --- carts ----------------------------------------------------------------- #
def test_payee_name_and_category_come_from_the_catalog(desk):
    items = [{"sku": "chips", "price": 5, "category": "5942", "payee": {"id": "m1"}}]
    assert desk.create_cart(items, "m3")["payee"] == {"id": "m3", "name": "Demo Casino", "category": "7995"}
    assert desk.create_cart(items, "nope")["reasons"] == ["payee_unknown"]


@pytest.mark.parametrize(
    "item",
    [
        {"price": -1},
        {"price": 5, "qty": -1},
        {"price": 5, "qty": 0},
        {"price": 5, "qty": 1.5},
        {"price": 5, "qty": True},
        {"price": 5, "qty": "2"},
        {"price": True},
        {"price": "5"},
        {"price": 0.001},
        {"price": 0},
        {"price": float("nan")},
        {"price": float("inf")},
        {"price": 10**30},
        {"price": 1, "qty": MAX_CART_MINOR},
        {},
    ],
)
def test_invalid_items_are_refused(desk, item):
    result = desk.create_cart([item], "m1")
    assert (result["outcome"], result["reasons"]) == ("deny", ["cart_invalid"])


def test_a_negative_line_cannot_offset_another(desk):
    assert desk.create_cart([{"price": 90}, {"price": -80}], "m1")["reasons"] == ["cart_invalid"]
    assert desk.create_cart([{"price": 90}, {"price": 80, "qty": -1}], "m1")["reasons"] == ["cart_invalid"]
    assert desk.create_cart([], "m1")["reasons"] == ["cart_invalid"]


def test_totals_are_exact_cents(desk):
    got = desk.create_cart([{"price": 0.1, "qty": 3}, {"price": 19.99}], "m1")
    assert (got["total_minor"], got["total"]) == (2029, 20.29)


@pytest.mark.parametrize(
    ("max_amount", "code"),
    [
        (9.99, "max_amount_exceeded"),
        (-1.0, "max_amount_exceeded"),
        (float("nan"), "max_amount_invalid"),
        (float("inf"), "max_amount_invalid"),
    ],
)
def test_max_amount_still_applies(settings, desk, max_amount, code):
    install(settings, CAP)
    assert_refused(desk.authorize(dpop(), cart(desk, 10), max_amount), code, desk=desk)


def test_unknown_cart_is_refused(desk):
    assert_refused(desk.authorize(dpop(), "cart-nope", 50), "cart_unknown", desk=desk)


# --- switching it on ------------------------------------------------------- #
def test_guard_is_off_by_default_and_then_needs_no_mandate(settings, monkeypatch):
    monkeypatch.delenv("GUARD_ENABLED", raising=False)
    assert Settings().guard_enabled is False
    settings.guard_enabled = False
    assert pay(new_desk(settings), 100, None, BEARER)["receipt"]["mandate_id"] is None


def test_cli_install_writes_a_mandate_the_server_accepts(settings, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("GUARD_MANDATE_DIR", str(settings.guard_mandate_dir))
    args = ["--user-key", str(tmp_path / "u.pem"), f"--agent-jkt={AGENT_JKT}", "--currency", "USD", "--max", "1000"]
    cli.main(["mandate", "create", *args, "--install"])
    settings.guard_trusted_issuers = (capsys.readouterr().out.strip().rpartition("=")[2],)
    assert "receipt" in pay(new_desk(settings), 10)
