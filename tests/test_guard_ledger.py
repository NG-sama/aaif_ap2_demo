import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from aaif_ap2_demo.guard.ledger import Ledger, Payment
from aaif_ap2_demo.guard.policy import Decision, Outcome, Reason, SpendState

ALLOW, DENY = Decision(Outcome.ALLOW), Decision(Outcome.DENY, (Reason("budget_exceeded", ""),))


def allow(state, now):
    return ALLOW


def pay(ledger, cart_id="c1", *, payer="agent", mandate_id="m", amount=100, decide=allow):
    make_receipt = lambda now, approval_id: {"receipt": {"cart_id": cart_id, "at": now}}
    return ledger.settle(Payment(cart_id, payer, mandate_id, amount), decide=decide, make_receipt=make_receipt)


def in_parallel(n, call):
    barrier = threading.Barrier(n)

    def run(i):
        barrier.wait()
        return call(i)

    with ThreadPoolExecutor(n) as pool:
        return list(pool.map(run, range(n)))


def test_concurrent_payments_cannot_overspend_a_budget(tmp_path):
    def within_300(state, now):
        time.sleep(0.02)  # hold the gap between check and record open
        return ALLOW if state.spent_minor + 100 <= 300 else DENY

    # One Ledger per call, as separate server processes would have.
    Ledger(tmp_path / "l.db")
    results = in_parallel(12, lambda i: pay(Ledger(tmp_path / "l.db"), f"c{i}", decide=within_300))

    assert sum(r.receipt is not None for r in results) == 3
    assert Ledger(tmp_path / "l.db").spend_state("m").spent_minor == 300


def test_concurrent_calls_pay_one_cart_once(tmp_path):
    ledger = Ledger(tmp_path / "l.db")
    results = in_parallel(8, lambda i: pay(ledger))
    assert ledger.spend_state("m").uses == 1
    assert sum(not r.repeated for r in results) == 1
    assert all(r.receipt == results[0].receipt for r in results)


def test_spending_survives_a_restart_and_is_kept_per_mandate(tmp_path):
    before = int(time.time())
    pay(Ledger(tmp_path / "l.db"), "c1", amount=100)
    pay(Ledger(tmp_path / "l.db"), "c2", amount=50)
    pay(Ledger(tmp_path / "l.db"), "c3", amount=7, mandate_id="other")
    pay(Ledger(tmp_path / "l.db"), "c4", amount=9, mandate_id=None)

    reopened = Ledger(tmp_path / "l.db")
    state = reopened.spend_state("m")
    assert (state.spent_minor, state.uses) == (150, 2)
    assert state.last_used_at >= before - 2
    assert reopened.spend_state("unused") == SpendState()
    assert reopened.total_paid_minor() == 166


@pytest.mark.parametrize("outcome", [Outcome.DENY, Outcome.NEEDS_APPROVAL])
def test_only_an_allow_is_recorded(tmp_path, outcome):
    ledger = Ledger(tmp_path / "l.db")
    assert pay(ledger, decide=lambda state, now: Decision(outcome)).receipt is None
    assert ledger.total_paid_minor() == 0
    assert pay(ledger).receipt is not None  # the lock was released


def test_a_receipt_is_not_given_to_another_caller(tmp_path):
    ledger = Ledger(tmp_path / "l.db")
    pay(ledger, payer="agent")
    other = pay(ledger, payer="someone-else")
    assert other.receipt is None
    assert [r.code for r in other.decision.reasons] == ["cart_already_paid"]


def test_a_failure_while_signing_records_nothing(tmp_path):
    ledger = Ledger(tmp_path / "l.db")

    def broken(now, approval_id):
        raise RuntimeError("no key")

    with pytest.raises(RuntimeError):
        ledger.settle(Payment("c1", "agent", "m", 100), decide=allow, make_receipt=broken)
    assert ledger.total_paid_minor() == 0


def test_a_ledger_deleted_while_running_raises(tmp_path):
    ledger = Ledger(tmp_path / "l.db")
    pay(ledger)
    (tmp_path / "l.db").unlink()
    with pytest.raises(sqlite3.Error):
        pay(ledger, "c2")
