import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from aaif_ap2_demo import cli, crypto
from aaif_ap2_demo.config import Settings
from aaif_ap2_demo.guard import approvals
from aaif_ap2_demo.guard.approvals import ApprovalError, ApprovalQueue
from aaif_ap2_demo.guard.approvals_cli import describe, quoted
from aaif_ap2_demo.guard.enforce import mandate_path
from aaif_ap2_demo.guard.mandate import create_mandate
from aaif_ap2_demo.payments import PaymentDesk

USER, AGENT, OTHER_AGENT, RECEIPT_KEY = (crypto.generate_ec_keypair() for _ in range(4))
LIMITS = [
    {"type": "payment.amount_range", "currency": "USD", "max": 50_00},
    {"type": "payment.budget", "currency": "USD", "max": 80_00},
    {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"},
    {"type": "payment.allowed_payees", "allowed": [{"id": "m1", "name": "Demo Books"}]},
    {"type": "x-aaif-demo.approval_threshold", "currency": "USD", "above": 40_00},
]


def principal(key=AGENT):
    return {"auth": "dpop", "client_id": "toy-agent", "jkt": crypto.key_thumbprint(key)}


@pytest.fixture
def settings(tmp_path):
    settings = Settings(
        guard_enabled=True,
        guard_trusted_issuers=(crypto.key_thumbprint(USER),),
        guard_mandate_dir=tmp_path / "mandates",
        guard_approval_ttl=600,
        ledger_path=tmp_path / "ledger.db",
        audit_log_path=tmp_path / "audit.log",
    )
    settings.guard_mandate_dir.mkdir()
    install(settings)
    return settings


@pytest.fixture
def desk(settings):
    return PaymentDesk(settings, lambda: RECEIPT_KEY)


@pytest.fixture
def queue(settings, desk):
    return ApprovalQueue(settings.ledger_path)


def install(settings, limits=LIMITS, agent=AGENT, ttl=3600):
    jkt = crypto.key_thumbprint(agent)
    token = create_mandate(user_key=USER, agent_jkt=jkt, constraints=limits, ttl_seconds=ttl)
    mandate_path(settings.guard_mandate_dir, jkt).write_text(token)


def cart(desk, price=45, **item):
    return desk.create_cart([{"sku": "atlas", "price": price, **item}], "m1")["cart_id"]


def pay(desk, cart_id, key=AGENT):
    return desk.authorize(principal(key), cart_id, 10**6)


def ask(desk, queue, **item):
    cart_id = cart(desk, **item)
    return cart_id, queue.get(pay(desk, cart_id)["approval_id"])


def sql(settings, statement, *params):
    with sqlite3.connect(settings.ledger_path) as db:
        db.execute(statement, params)
    db.close()


def state(queue, request):
    return queue.get(request.approval_id).state


# --- the normal path ------------------------------------------------------- #
def test_an_approved_cart_is_paid_once(desk, queue):
    cart_id, request = ask(desk, queue)
    assert pay(desk, cart_id)["approval_id"] == request.approval_id  # asking again opens no second request
    assert desk.status(principal(), cart_id)["status"] == "pending"

    queue.approve(request, USER)
    assert desk.status(principal(), cart_id)["status"] == "approved"
    assert desk.balance("acct-alice") == 250.0  # approving moves no money

    paid = pay(desk, cart_id)
    assert paid["receipt"]["approval_id"] == request.approval_id
    assert pay(desk, cart_id) == paid
    assert desk.balance("acct-alice") == 205.0
    assert (state(queue, request), desk.status(principal(), cart_id)["status"]) == ("consumed", "paid")


def test_parallel_retries_use_an_approval_once(desk, queue):
    cart_id, request = ask(desk, queue)
    queue.approve(request, USER)
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _: pay(desk, cart_id), range(8)))
    assert all(r == results[0] and "receipt" in r for r in results)
    assert desk.balance("acct-alice") == 205.0


# --- an approval covers one exact payment ---------------------------------- #
def test_an_approval_does_not_move_to_another_cart(desk, queue):
    _, request = ask(desk, queue)
    queue.approve(request, USER)
    other = desk.create_cart([{"sku": "gift card", "price": 45}], "m1")["cart_id"]
    assert pay(desk, other)["outcome"] == "needs_approval"
    assert state(queue, request) == "approved"


@pytest.mark.parametrize(
    "change",
    [
        {"items": [{"sku": "gift card", "price": 45}]},
        {"total_minor": 46_00},
        {"payee": {"id": "m2", "name": "Demo Stationery", "category": "5943"}},
    ],
)
def test_changing_the_cart_after_approval_voids_it(settings, desk, queue, change):
    install(settings, [c for c in LIMITS if c["type"] != "payment.allowed_payees"])
    cart_id, request = ask(desk, queue)
    queue.approve(request, USER)
    desk._carts[cart_id].update(change)
    assert pay(desk, cart_id)["reasons"] == ["approval_invalid"]
    assert desk.balance("acct-alice") == 250.0


def test_changing_the_cart_while_it_waits_voids_the_request(desk, queue):
    cart_id, _ = ask(desk, queue)
    desk._carts[cart_id]["items"] = [{"sku": "gift card", "price": 45}]
    assert pay(desk, cart_id)["reasons"] == ["approval_invalid"]


@pytest.mark.parametrize("column", ["items_hash", "amount_minor", "payee_id"])
def test_the_signature_is_checked_not_the_row(settings, desk, queue, column):
    """Changing the cart and the stored row together still leaves the signed facts."""
    install(settings, [c for c in LIMITS if c["type"] != "payment.allowed_payees"])
    cart_id, request = ask(desk, queue)
    queue.approve(request, USER)
    stored = desk._carts[cart_id]
    stored.update(
        items=[{"sku": "gift card", "price": 45}] if column == "items_hash" else stored["items"],
        total_minor=46_00 if column == "amount_minor" else stored["total_minor"],
        payee={"id": "m2", "name": "x", "category": "5943"} if column == "payee_id" else stored["payee"],
    )
    new = {
        "items_hash": approvals.hash_items(approvals.freeze_items(stored["items"])),
        "amount_minor": stored["total_minor"],
        "payee_id": stored["payee"]["id"],
    }[column]
    sql(settings, f"UPDATE approvals SET {column} = ?", new)
    result = desk.authorize(principal(), cart_id, 10**6)
    assert result["reasons"] == ["approval_invalid"]
    assert "signed facts" in settings.audit_log_path.read_text().splitlines()[-1]


def test_another_agent_key_cannot_use_the_approval(settings, desk, queue):
    install(settings, agent=OTHER_AGENT)
    cart_id, request = ask(desk, queue)
    queue.approve(request, USER)
    assert desk.status(principal(OTHER_AGENT), cart_id)["status"] == "not_requested"
    assert pay(desk, cart_id, OTHER_AGENT)["outcome"] == "needs_approval"


def test_a_new_mandate_voids_earlier_approvals(settings, desk, queue):
    cart_id, request = ask(desk, queue)
    queue.approve(request, USER)
    install(settings)
    assert pay(desk, cart_id)["outcome"] == "needs_approval"


# --- only the user's key approves ------------------------------------------ #
def test_only_the_key_that_signed_the_mandate_can_approve(desk, queue):
    _, request = ask(desk, queue)
    for key in (AGENT, OTHER_AGENT):
        with pytest.raises(ApprovalError, match="did not sign the mandate"):
            queue.approve(request, key)
    assert state(queue, request) == "pending"


@pytest.mark.parametrize("forgery", ["none", "agent", "mandate"])
def test_writing_approved_into_the_database_pays_nothing(settings, desk, queue, forgery):
    cart_id, request = ask(desk, queue)
    statement = None
    if forgery == "agent":  # sign with the agent key, as if it were the issuer
        queue.approve(replace(request, issuer_jkt=crypto.key_thumbprint(AGENT)), AGENT)
        statement = queue.get(request.approval_id).statement
    elif forgery == "mandate":  # a real user signature, over something else
        statement = mandate_path(settings.guard_mandate_dir, crypto.key_thumbprint(AGENT)).read_text()
    sql(settings, "UPDATE approvals SET state = 'approved', statement = ?", statement)
    assert pay(desk, cart_id)["reasons"] == ["approval_invalid"]
    assert desk.balance("acct-alice") == 250.0


# --- an approval lifts the threshold and nothing else ---------------------- #
def test_the_budget_is_checked_again_when_paying(desk, queue):
    cart_id, request = ask(desk, queue)
    queue.approve(request, USER)
    assert "receipt" in pay(desk, cart(desk, 40))
    assert pay(desk, cart_id)["reasons"] == ["budget_exceeded"]
    assert state(queue, request) == "approved"  # a refusal does not use it up


def test_a_hard_deny_is_never_offered_for_approval(desk, queue):
    assert pay(desk, cart(desk, 60))["reasons"] == ["amount_above_max"]
    assert queue.list() == []


def test_a_deadline_never_outlives_the_mandate(settings, desk, queue):
    install(settings, ttl=60)
    _, request = ask(desk, queue)
    assert request.expires_at <= time.time() + 60


# --- deny, expiry and races ------------------------------------------------ #
def test_a_denied_cart_stays_denied(desk, queue):
    cart_id, request = ask(desk, queue)
    queue.deny(request.approval_id)
    assert pay(desk, cart_id)["reasons"] == ["approval_denied"]
    assert desk.status(principal(), cart_id)["status"] == "denied"
    with pytest.raises(ApprovalError, match="already denied"):
        queue.approve(request, USER)


def test_an_unused_approval_can_be_taken_back(desk, queue):
    cart_id, request = ask(desk, queue)
    queue.approve(request, USER)
    queue.deny(request.approval_id)
    assert pay(desk, cart_id)["reasons"] == ["approval_denied"]


def test_an_expired_request_cannot_be_approved(desk, queue):
    _, request = ask(desk, queue)
    with pytest.raises(ApprovalError, match="already expired"):
        queue.approve(request, USER, now=request.expires_at)


def test_an_expired_approval_does_not_pay_and_asks_again(settings, desk, queue):
    cart_id, request = ask(desk, queue)
    queue.approve(request, USER)
    sql(settings, "UPDATE approvals SET expires_at = 1")
    assert desk.status(principal(), cart_id)["status"] == "expired"
    again = pay(desk, cart_id)
    assert again["outcome"] == "needs_approval" and again["approval_id"] != request.approval_id


def test_the_signed_deadline_counts_not_the_stored_one(settings, desk, queue):
    cart_id, request = ask(desk, queue)
    queue.approve(replace(request, expires_at=int(time.time()) - 1), USER)
    assert pay(desk, cart_id)["reasons"] == ["approval_invalid"]


def test_of_two_people_deciding_at_once_one_wins(desk, queue):
    _, request = ask(desk, queue)

    def approve(_):
        try:
            queue.approve(request, USER)
        except ApprovalError:
            return False
        return True

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(approve, range(8))) == 1


def test_an_agent_cannot_flood_the_person(desk, queue):
    for _ in range(approvals.MAX_PENDING_PER_MANDATE):
        assert pay(desk, cart(desk))["outcome"] == "needs_approval"
    assert pay(desk, cart(desk))["reasons"] == ["approval_queue_full"]


def test_status_changes_nothing_and_knows_only_the_callers_carts(desk, queue):
    cart_id = cart(desk)
    assert desk.status(principal(), cart_id)["status"] == "not_requested"
    assert queue.list() == []
    assert desk.status(principal(), "cart-nope")["reasons"] == ["cart_unknown"]


# --- what the person sees -------------------------------------------------- #
HOSTILE = 'x"\nPay       1.00 USD\r\x1b[2J\x7f\u202e\u2028\u0430'


def test_cart_text_cannot_leave_its_quotes(desk, queue):
    _, request = ask(desk, queue, name=HOSTILE, **{HOSTILE: [HOSTILE]})
    shown = describe(request)
    assert all(" " <= ch <= "~" for ch in shown.replace("\n", ""))
    assert [line for line in shown.splitlines() if line.startswith("Pay ")] == ["Pay       45.00 USD"]
    assert '"x\\"\\nPay' in shown


def test_long_text_is_shortened_and_says_so():
    assert quoted("a" * 100, 10) == f'"{"a" * 10}" (+90 more)'
    assert quoted("\n" * 10, 5) == '"\\n\\n" (+8 more)'
    assert quoted("", 5) == '""'


def test_lines_that_do_not_match_the_hash_are_not_shown_or_signed(settings, desk, queue):
    _, request = ask(desk, queue)
    sql(settings, "UPDATE approvals SET items_json = ?", '[{"price":45,"sku":"harmless"}]')
    request = queue.get(request.approval_id)
    for act in (lambda: describe(request), lambda: queue.approve(request, USER)):
        with pytest.raises(ApprovalError, match="do not match"):
            act()


@pytest.fixture
def user_pem(settings, tmp_path, monkeypatch):
    monkeypatch.setenv("GUARD_LEDGER_PATH", str(settings.ledger_path))
    crypto.save_private_key(USER, tmp_path / "user.pem")
    return str(tmp_path / "user.pem")


def test_cli_approves_only_after_the_person_types_it(desk, queue, user_pem, monkeypatch, capsys):
    cart_id, request = ask(desk, queue)
    command = ["approvals", "approve", request.approval_id, "--user-key", user_pem]
    monkeypatch.setattr("builtins.input", lambda _: "y")
    with pytest.raises(SystemExit, match="not approved"):
        cli.main(command)
    assert state(queue, request) == "pending"

    monkeypatch.setattr("builtins.input", lambda _: "approve")
    cli.main(command)
    assert "45.00 USD" in capsys.readouterr().out
    assert "receipt" in pay(desk, cart_id)


def test_cli_list_show_and_deny(desk, queue, user_pem, capsys):
    _, request = ask(desk, queue)
    cli.main(["approvals", "list"])
    cli.main(["approvals", "show", request.approval_id, "--json"])
    cli.main(["approvals", "deny", request.approval_id])
    out = capsys.readouterr().out
    assert request.approval_id in out and '"amount_minor": 4500' in out
    cli.main(["approvals", "list"])
    assert "nothing is waiting" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="no such approval"):
        cli.main(["approvals", "deny", "apr-nope"])


def test_cli_does_not_create_a_missing_ledger(tmp_path, monkeypatch):
    monkeypatch.setenv("GUARD_LEDGER_PATH", str(tmp_path / "typo.db"))
    with pytest.raises(SystemExit, match="no ledger"):
        cli.main(["approvals", "list"])
    assert not (tmp_path / "typo.db").exists()


# --- a threshold over a period ---------------------------------------------- #
PERIOD = 3600
WITH_PERIOD = [*LIMITS[:-1], {**LIMITS[-1], "above": 20_00, "period_seconds": PERIOD}]


def age_payments(settings, seconds):
    sql(settings, "UPDATE payments SET paid_at = paid_at - ?", seconds)


def test_split_payments_reach_the_threshold_together(settings, desk):
    install(settings, WITH_PERIOD)
    assert "receipt" in pay(desk, cart(desk, 15))
    held = cart(desk, 15)
    assert pay(desk, held)["reasons"] == ["approval_required"]
    assert "receipt" in pay(desk, cart(desk, 5))  # 20.00 together is not above 20.00

    age_payments(settings, PERIOD)
    assert "receipt" in pay(desk, held)


def test_parallel_split_payments_cannot_pass_the_threshold(settings, desk):
    install(settings, WITH_PERIOD)
    carts = [cart(desk, 15) for _ in range(4)]
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda c: pay(desk, c), carts))
    assert sum("receipt" in r for r in results) == 1


def test_an_approved_payment_does_not_use_up_the_period(settings, desk, queue):
    install(settings, WITH_PERIOD)
    cart_id, request = ask(desk, queue, price=30)
    queue.approve(request, USER)
    assert "receipt" in pay(desk, cart_id)
    assert "receipt" in pay(desk, cart(desk, 20))


def test_a_denied_cart_stays_denied_after_the_period(settings, desk, queue):
    install(settings, WITH_PERIOD)
    pay(desk, cart(desk, 15))
    cart_id, request = ask(desk, queue, price=15)
    queue.deny(request.approval_id)
    age_payments(settings, PERIOD)
    assert pay(desk, cart_id)["reasons"] == ["approval_denied"]
    assert desk.balance("acct-alice") == 235.0


def test_a_question_is_closed_when_the_cart_is_paid_without_it(settings, desk, queue):
    install(settings, WITH_PERIOD)
    pay(desk, cart(desk, 15))
    cart_id, request = ask(desk, queue, price=15)
    age_payments(settings, PERIOD)
    assert pay(desk, cart_id)["receipt"]["approval_id"] is None
    assert state(queue, request) == "expired"
