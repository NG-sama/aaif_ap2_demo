"""Decisions and mandates that a browser signed. The key never touches this host.

``vectors/device-signed.json`` comes from WebCrypto, so these tests also show that both
sides agree on every byte.
"""

import json
from dataclasses import asdict
from pathlib import Path

import pytest

from aaif_ap2_demo import cli, crypto
from aaif_ap2_demo.guard import approvals
from aaif_ap2_demo.guard.approvals import ApprovalError, ApprovalQueue, Facts, State
from aaif_ap2_demo.guard.ledger import connect
from aaif_ap2_demo.guard.mandate import MandateError, create_mandate, verify_mandate

VECTORS = json.loads((Path(__file__).parent / "vectors" / "device-signed.json").read_text(encoding="utf-8"))
NOW, JKT, FACTS = VECTORS["now"], VECTORS["jkt"], Facts(**VECTORS["facts"])
APPROVE, DENY, MANDATE = (".".join(VECTORS[name]) for name in ("approve", "deny", "mandate"))
ID = "apr-0000000000000001"


@pytest.fixture
def queue(tmp_path):
    return ApprovalQueue(tmp_path / "ledger.db")


def hold(queue, **over):
    row = {
        "approval_id": ID,
        "state": "pending",
        **asdict(FACTS),
        "issuer_jkt": JKT,
        "payee_name": "Demo Books",
        "items_json": VECTORS["items_json"],
        "reasons": "[]",
        "expires_at": NOW + 900,
        **over,
    }
    db = connect(queue._path)
    db.execute(f"INSERT INTO approvals ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
    db.close()


def test_a_browser_and_this_code_agree_on_the_item_hash():
    assert approvals.hash_items(VECTORS["items_json"]) == FACTS.items_hash
    assert approvals.freeze_items(json.loads(VECTORS["items_json"])) == VECTORS["items_json"]


@pytest.mark.parametrize(("statement", "state"), [(APPROVE, State.APPROVED), (DENY, State.DENIED)])
def test_a_signed_decision_is_taken_and_kept(queue, statement, state):
    hold(queue)
    decided = queue.submit(statement, NOW)
    assert (decided.state, decided.statement) == (state, statement)
    with pytest.raises(ApprovalError, match=f"already {state}"):
        queue.submit(statement, NOW)


def test_a_denial_takes_back_an_approval_but_not_the_reverse(queue):
    hold(queue)
    queue.submit(APPROVE, NOW)
    assert queue.submit(DENY, NOW).state is State.DENIED
    with pytest.raises(ApprovalError, match="already denied"):
        queue.submit(APPROVE, NOW)


@pytest.mark.parametrize(
    "change",
    [
        {"amount_minor": 4501},
        {"payee_id": "m2"},
        {"cart_id": "cart-2"},
        {"items_hash": "x"},
        {"agent_jkt": "B" * 43},
        {"mandate_id": "mandate-2"},
    ],
)
@pytest.mark.parametrize("statement", [APPROVE, DENY])
def test_a_decision_about_other_facts_is_refused(queue, statement, change):
    hold(queue, **change)
    with pytest.raises(ApprovalError, match="signed facts"):
        queue.submit(statement, NOW)
    assert queue.get(ID, NOW).state is State.PENDING


def test_only_the_key_that_signed_the_mandate_decides(queue):
    hold(queue, issuer_jkt="C" * 43)
    with pytest.raises(ApprovalError, match="not signed by the key"):
        queue.submit(APPROVE, NOW)


def test_lines_that_changed_in_the_ledger_are_not_approved(queue):
    hold(queue, items_json='[{"price":45.0,"sku":"other"}]')
    with pytest.raises(ApprovalError, match="do not match"):
        queue.submit(APPROVE, NOW)


def test_a_late_decision_is_refused(queue):
    hold(queue)
    with pytest.raises(ApprovalError, match="expired"):
        queue.submit(APPROVE, NOW + 900)


@pytest.mark.parametrize("statement", ["", "a.b.c", MANDATE, APPROVE[:-4] + "AAAA", "é"])
def test_anything_else_is_refused(queue, statement):
    hold(queue)
    with pytest.raises(ApprovalError):
        queue.submit(statement, NOW)
    assert queue.get(ID, NOW).state is State.PENDING


@pytest.mark.parametrize("claims", [{"decision": "maybe"}, {"decision": None}, {"jti": ["x"]}, {"extra": 1}])
def test_odd_claims_from_the_right_key_are_refused(queue, claims):
    key = crypto.generate_ec_keypair()
    jkt = crypto.key_thumbprint(key)
    hold(queue, issuer_jkt=jkt)
    payload = {**approvals._claims(ID, jkt, FACTS), "iat": NOW, "exp": NOW + 900, **claims}
    header = {"typ": approvals.JWS_TYP, "alg": "ES256", "jwk": crypto.public_jwk(key)}
    with pytest.raises(ApprovalError):
        queue.submit(crypto.jws_sign(header, payload, key), NOW)


def test_a_mandate_signed_in_a_browser_verifies():
    assert verify_mandate(MANDATE, trusted_issuers=[JKT], now=NOW).issuer_jkt == JKT
    with pytest.raises(MandateError, match="mandate_untrusted_issuer"):
        verify_mandate(MANDATE, trusted_issuers=["C" * 43], now=NOW)


# --- CLI -------------------------------------------------------------------- #
def signed_mandate(tmp_path, agent_jkt):
    key = crypto.generate_ec_keypair()
    cap = {"type": "payment.amount_range", "currency": "USD", "max": 5000}
    path = tmp_path / "mandate.jws"
    path.write_text(create_mandate(user_key=key, agent_jkt=agent_jkt, constraints=[cap], ttl_seconds=60))
    return path, crypto.key_thumbprint(key)


def test_cli_installs_a_mandate_only_for_a_trusted_key(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("GUARD_MANDATE_DIR", str(tmp_path / "mandates"))
    path, user = signed_mandate(tmp_path, "A" * 43)
    with pytest.raises(SystemExit, match="mandate_untrusted_issuer"):
        cli.main(["mandate", "install", str(path), f"--trust={'C' * 43}"])
    cli.main(["mandate", "install", str(path), f"--trust={user}"])
    assert f"GUARD_TRUSTED_ISSUERS={user}" in capsys.readouterr().out
    assert (tmp_path / "mandates" / f"{'A' * 43}.jws").read_text().strip() == path.read_text()


def test_cli_does_not_let_a_mandate_choose_a_path(tmp_path, monkeypatch):
    monkeypatch.setenv("GUARD_MANDATE_DIR", str(tmp_path / "mandates"))
    path, user = signed_mandate(tmp_path, "../../escaped")
    with pytest.raises(SystemExit, match="thumbprint"):
        cli.main(["mandate", "install", str(path), f"--trust={user}"])


def test_cli_takes_a_statement_from_a_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("GUARD_LEDGER_PATH", str(tmp_path / "ledger.db"))
    monkeypatch.setattr("aaif_ap2_demo.guard.approvals.time.time", lambda: NOW)
    hold(ApprovalQueue(tmp_path / "ledger.db"))
    (tmp_path / "statement").write_text(APPROVE + "\n")
    cli.main(["approvals", "submit", str(tmp_path / "statement")])
    assert f"approved {ID}" in capsys.readouterr().out
