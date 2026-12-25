"""The guard's side of the approval console. console/e2e has the test with the real one."""

import json
from pathlib import Path

import httpx2
import pytest

from aaif_ap2_demo import cli
from aaif_ap2_demo.guard import approvals_cli
from aaif_ap2_demo.guard.approvals import ApprovalQueue
from aaif_ap2_demo.guard.console_sync import ConsoleError, Refused, open_client, sync
from aaif_ap2_demo.guard.ledger import connect

VECTORS = json.loads((Path(__file__).parent / "vectors" / "device-signed.json").read_text())
NOW, JKT = VECTORS["now"], VECTORS["jkt"]
ID = "apr-0000000000000001"
APPROVE, DENY = (".".join(VECTORS[name]) for name in ("approve", "deny"))


@pytest.fixture
def queue(tmp_path):
    queue = ApprovalQueue(tmp_path / "ledger.db")
    add(queue, tmp_path)
    return queue


def add(queue, folder, **over):
    row = {
        "approval_id": ID,
        "state": "pending",
        **VECTORS["facts"],
        "issuer_jkt": JKT,
        "payee_name": "Demo Books",
        "items_json": VECTORS["items_json"],
        "reasons": '["approval_required: 4500 is above 2000"]',
        "expires_at": NOW + 900,
        **over,
    }
    db = connect(folder / "ledger.db")
    db.execute(f"INSERT INTO approvals ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
    db.close()


class Console:
    """Records what it is told, and answers with what the test wants."""

    def __init__(self, *statements, answer=None):
        self.statements, self.answer, self.calls = statements, answer, []

    def __call__(self, request):
        assert request.headers["authorization"] == "Bearer secret"
        reports = json.loads(request.content)["variables"]["requests"]
        self.calls.append(reports)
        if self.answer:
            return self.answer(reports)
        return httpx2.Response(200, json={"data": {"report": [{"statement": s} for s in self.statements]}})


def run(queue, console, now=NOW):
    told = []
    with open_client("https://console.test", "secret", httpx2.MockTransport(console)) as client:
        sync(queue, client, JKT, told.append, now)
    return told


def refuse(message, code="REFUSED"):
    return httpx2.Response(200, json={"errors": [{"message": message, "extensions": {"code": code}}]})


@pytest.mark.parametrize(("statement", "state"), [(APPROVE, "approved"), (DENY, "denied")])
def test_a_signed_decision_reaches_the_ledger(queue, statement, state):
    assert run(queue, Console(statement)) == [f"{state} {ID}"]
    assert queue.get(ID, NOW).state == state


def test_the_console_sees_the_request_and_then_its_state(queue):
    console = Console(APPROVE)
    run(queue, console)
    console.statements = ()
    run(queue, console)
    first, second = (calls[0] for calls in console.calls)
    assert (first["approvalId"], first["amountMinor"], first["itemsJson"]) == (ID, 4500, VECTORS["items_json"])
    assert (first["status"], second["status"]) == ("PENDING", "APPROVED")


def test_a_console_cannot_decide_by_itself(queue):
    head, body, signature = APPROVE.split(".")
    for forged in ("", "x", f"{head}.{body}.{signature[::-1]}", ".".join(VECTORS["mandate"])):
        assert run(queue, Console(forged))[0].startswith("refused a statement")
    assert queue.get(ID, NOW).state == "pending"


def test_requests_of_other_users_stay_here(queue, tmp_path):
    add(queue, tmp_path, approval_id="apr-0000000000000002", issuer_jkt="B" * 43)
    add(queue, tmp_path, approval_id="apr-0000000000000003", expires_at=NOW - 100_000)
    console = Console()
    run(queue, console)
    assert [r["approvalId"] for r in console.calls[0]] == [ID]


def test_open_requests_come_before_old_ones(queue, tmp_path):
    for n in range(100):
        add(queue, tmp_path, approval_id=f"apr-{n + 16:016x}", state="consumed", expires_at=NOW + 5000)
    console = Console()
    run(queue, console)
    assert len(console.calls[0]) == 100
    assert console.calls[0][0]["approvalId"] == ID


def test_one_bad_request_does_not_hide_the_others(queue, tmp_path):
    add(queue, tmp_path, approval_id="apr-0000000000000002")

    def answer(reports):
        if any(r["approvalId"].endswith("2") for r in reports):
            return refuse("bad items_json.")
        return httpx2.Response(200, json={"data": {"report": [{"statement": APPROVE}]}})

    told = run(queue, Console(answer=answer))
    assert told == ["the console does not take apr-0000000000000002: bad items_json.", f"approved {ID}"]


def test_a_wrong_token_is_not_tried_for_each_request(queue):
    console = Console(answer=lambda _: refuse("The bridge token is not valid.", "UNAUTHENTICATED"))
    with pytest.raises(Refused, match="not valid"):
        run(queue, console)
    assert len(console.calls) == 1


@pytest.mark.parametrize(
    "body", ["", "[]", "{}", '{"data":null}', '{"data":{"report":[{"statement":1}]}}', '{"errors":[1]}']
)
def test_an_odd_answer_is_a_console_error(queue, body):
    with pytest.raises(ConsoleError):
        run(queue, Console(answer=lambda _: httpx2.Response(200, text=body)))


def test_a_dead_console_is_a_console_error(queue):
    def answer(_):
        raise httpx2.ConnectError("no route")

    with pytest.raises(ConsoleError, match="does not answer"):
        run(queue, Console(answer=answer))


@pytest.mark.parametrize("url", ["http://console.test", "console.test", "ftp://localhost", ""])
def test_the_token_is_not_sent_in_the_clear(url):
    with pytest.raises(ValueError, match="https"):
        open_client(url, "secret")


@pytest.mark.parametrize(
    ("token", "user", "message"), [("", JKT, "APPROVAL_CONSOLE_TOKEN"), ("a\nb", JKT, "TOKEN"), ("a", "x", "--user")]
)
def test_the_command_explains_what_is_missing(queue, tmp_path, monkeypatch, token, user, message):
    monkeypatch.setenv("GUARD_LEDGER_PATH", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("APPROVAL_CONSOLE_TOKEN", token)
    with pytest.raises(SystemExit, match=message):
        cli.main(["approvals", "sync", "--console", "https://console.test", "--user", user, "--once"])


def test_the_command_prints_no_control_characters(queue, tmp_path, monkeypatch):
    monkeypatch.setenv("GUARD_LEDGER_PATH", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("APPROVAL_CONSOLE_TOKEN", "secret")
    transport = httpx2.MockTransport(Console(answer=lambda _: refuse("\x1b[2Japproved\u202e", "UNAUTHENTICATED")))
    monkeypatch.setattr(approvals_cli, "open_client", lambda url, token: open_client(url, token, transport))
    with pytest.raises(SystemExit) as stopped:
        cli.main(["approvals", "sync", "--console", "https://console.test", "--user", JKT, "--once"])
    assert str(stopped.value) == "error: ?[2Japproved?"
