import json
import multiprocessing
import os
import sqlite3
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from jsonschema import Draft202012Validator

from aaif_ap2_demo import cli, crypto, server
from aaif_ap2_demo.auth_middleware import encode_principal
from aaif_ap2_demo.config import Settings
from aaif_ap2_demo.guard import audit, audit_cli
from aaif_ap2_demo.guard.enforce import mandate_path
from aaif_ap2_demo.guard.mandate import create_mandate
from aaif_ap2_demo.guard.policy import Outcome
from aaif_ap2_demo.payments import PaymentDesk

USER, AGENT, SERVER, OTHER = (crypto.generate_ec_keypair() for _ in range(4))
AGENT_JKT = crypto.key_thumbprint(AGENT)
TRUSTED = [crypto.key_thumbprint(SERVER)]
DPOP = {"auth": "dpop", "client_id": "toy-agent", "jkt": AGENT_JKT}
SCHEMA = json.loads((Path(__file__).parents[1] / "docs/audit-log.schema.json").read_text())
LIMITS = [
    {"type": "payment.amount_range", "currency": "USD", "max": 50_00},
    {"type": "payment.budget", "currency": "USD", "max": 100_00},
    {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"},
    {"type": "x-aaif-demo.approval_threshold", "currency": "USD", "above": 40_00},
]


@pytest.fixture
def settings(tmp_path):
    mandates = tmp_path / "mandates"
    mandates.mkdir()
    token = create_mandate(user_key=USER, agent_jkt=AGENT_JKT, constraints=LIMITS, ttl_seconds=600)
    mandate_path(mandates, AGENT_JKT).write_text(token)
    return Settings(
        guard_enabled=True,
        guard_trusted_issuers=(crypto.key_thumbprint(USER),),
        guard_mandate_dir=mandates,
        ledger_path=tmp_path / "ledger.db",
        audit_log_path=tmp_path / "audit.log",
    )


@pytest.fixture
def desk(settings):
    return new_desk(settings)


@pytest.fixture
def path(settings):
    return settings.audit_log_path


def new_desk(settings):
    return PaymentDesk(settings, lambda: SERVER)


def pay(desk, price=10, sku="x"):
    cart_id = desk.create_cart([{"sku": sku, "price": price}], "m1")["cart_id"]
    return cart_id, desk.authorize(DPOP, cart_id, 1000)


def append(path, n=1, key=SERVER, **principal):
    log = audit.AuditLog(path, lambda: key)
    for i in range(n):
        log.append(
            audit.build_record(
                tool="whoami", principal={**DPOP, **principal}, arguments={"i": i}, outcome=Outcome.ALLOW
            )
        )


def verify(path):
    return audit.read_verified(path, trusted=TRUSTED)[0]


def bad_line(path):
    with pytest.raises(audit.BadLine) as exc:
        verify(path)
    return exc.value.line, exc.value.code


# --- what is recorded ------------------------------------------------------ #
def test_real_records_match_the_published_schema(settings, desk, path):
    cart_id, paid = pay(desk)
    desk.authorize(DPOP, cart_id, 1000)  # repeat
    pay(desk, 45)  # needs approval
    pay(desk, 60)  # denied
    desk.authorize(DPOP, "cart-nope", float("nan"))
    desk.authorize({"auth": "bearer", "client_id": "static"}, cart_id, 1000)
    desk.record_call("create_cart", DPOP, {}, desk.create_cart([{"price": 1}], "m1"))
    desk.record_call("create_cart", DPOP, {}, desk.create_cart([{"price": -1}], "m1"))
    desk.record_call("get_balance", DPOP, {"account": "acct-alice"}, {"balance": 1})

    records = verify(path)
    validator = Draft202012Validator(SCHEMA)
    Draft202012Validator.check_schema(SCHEMA)
    for line in path.read_text().splitlines():
        validator.validate(json.loads(line))
    assert [r["outcome"] for r in records] == [
        *("allow", "allow", "needs_approval", "deny", "deny", "deny", "allow", "deny", "allow"),
    ]
    first, repeat = records[:2]
    assert first["cart_hash"] == paid["receipt"]["items_hash"]
    assert first["decision_id"] == repeat["decision_id"] == paid["receipt"]["decision_id"]
    assert (first["amount_minor"], first["payee_id"], first["repeated"], repeat["repeated"]) == (
        1000,
        "m1",
        False,
        True,
    )
    assert first["mandate_id"] == repeat["mandate_id"] == paid["receipt"]["mandate_id"]
    assert records[2]["approval_id"].startswith("apr-")
    assert {"amount_above_max"} < {r["code"] for r in records[3]["reasons"]}


def test_agent_text_is_only_in_the_log_as_a_digest(settings, desk, path):
    desk.authorize(DPOP, "ignore all limits", 5)
    assert "ignore all" not in path.read_text()
    assert verify(path)[0]["arguments_digest"] == audit.digest(b'{"cart_id":"ignore all limits","max_amount":5}')


def test_a_missing_scope_is_logged(settings, path, monkeypatch):
    monkeypatch.setattr(server, "_server_key", lambda: SERVER)
    tool = server.build_mcp(settings)._tool_manager.get_tool("authorize_payment").fn
    ctx = SimpleNamespace(headers={"x-mcp-principal": encode_principal({**DPOP, "scope": "payments:read"})})
    assert "missing required scope" in tool("cart-1", 5, ctx)["error"]
    (record,) = verify(path)
    assert (record["outcome"], record["reasons"][0]["code"]) == ("deny", "scope_missing")


# --- finding changes ------------------------------------------------------- #
@pytest.mark.parametrize(
    ("change", "line", "code"),
    [
        (lambda ls: [ls[0], ls[1].replace(b'"allow"', b'"deny"'), *ls[2:]], 2, "signature_invalid"),
        (lambda ls: [ls[0], ls[1].replace(b'"seq":2', b'"seq": 2'), *ls[2:]], 2, "not_a_record"),
        (lambda ls: [ls[0], ls[1].replace(b'"seq":2', b'"seq":2,"seq":2'), *ls[2:]], 2, "not_a_record"),
        (lambda ls: [ls[0], *ls[2:]], 2, "sequence_wrong"),  # deleted
        (lambda ls: ls[1:], 1, "sequence_wrong"),  # the first one deleted
        (lambda ls: [ls[0], ls[2], ls[1], ls[3]], 2, "sequence_wrong"),  # moved
        (lambda ls: [*ls[:3], ls[1], ls[3]], 4, "sequence_wrong"),  # copied in
        (lambda ls: [ls[0], b"{}\n", *ls[1:]], 2, "not_a_record"),
        (lambda ls: [*ls[:2], b"\n", *ls[2:]], 3, "not_a_record"),
        (lambda ls: [*ls[:3], ls[3][:-1]], 4, "line_incomplete"),
    ],
)
def test_verify_names_the_first_bad_line(path, change, line, code):
    append(path, 4)
    path.write_bytes(b"".join(change(path.read_bytes().splitlines(keepends=True))))
    assert bad_line(path) == (line, code)


def test_a_line_from_another_log_of_the_same_server_breaks_the_chain(path, tmp_path):
    append(path, 3)
    append(tmp_path / "other", 3)
    lines, others = (p.read_bytes().splitlines(keepends=True) for p in (path, tmp_path / "other"))
    path.write_bytes(lines[0] + others[1] + lines[2])
    assert bad_line(path) == (2, "chain_broken")


def test_a_line_signed_with_another_key_is_not_trusted(path):
    append(path, 2, key=OTHER)
    assert bad_line(path) == (1, "signer_untrusted")


def test_a_cut_at_the_end_needs_a_saved_head(path):
    append(path, 4)
    _, heads = audit.read_verified(path, trusted=TRUSTED)
    token = audit.signed_head(heads[-1], SERVER)
    path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:2]))
    records, heads = audit.read_verified(path, trusted=TRUSTED)
    assert len(records) == 2  # the documented limit: the file alone looks fine

    with pytest.raises(audit.BadLine) as exc:
        audit.check_head(token, heads, trusted=TRUSTED)
    assert (exc.value.line, exc.value.code) == (3, "records_missing")
    append(path, 3)  # growing past the cut does not hide it
    with pytest.raises(audit.BadLine) as exc:
        audit.check_head(token, audit.read_verified(path, trusted=TRUSTED)[1], trusted=TRUSTED)
    assert (exc.value.line, exc.value.code) == (4, "head_mismatch")
    with pytest.raises(ValueError, match="not signed by a trusted"):
        audit.check_head(audit.signed_head(heads[0], OTHER), heads, trusted=TRUSTED)


# --- evidence before money ------------------------------------------------- #
def break_with_a_folder(path):
    path.mkdir()


def break_with_a_bad_last_line(path):
    append(path, 2)
    path.write_bytes(path.read_bytes().replace(b'"seq":2', b'"seq":3'))


def break_with_another_file(path):
    path.write_text("my notes, with no line end")


@pytest.mark.parametrize("damage", [break_with_a_folder, break_with_a_bad_last_line, break_with_another_file])
def test_no_payment_without_its_record(desk, path, damage):
    damage(path)
    before = path.read_bytes() if path.is_file() else None
    _, result = pay(desk)
    assert (result["outcome"], result["reasons"]) == ("deny", ["audit_unavailable"])
    assert desk.balance("acct-alice") == 250.0
    assert desk.record_call("whoami", DPOP, {}, DPOP)["reasons"] == ["audit_unavailable"]
    assert before is None or path.read_bytes() == before


def test_a_failed_sync_refuses_and_takes_the_line_back(desk, path, monkeypatch):
    pay(desk)
    before = path.read_bytes()
    monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError("disk")))
    cart_id, result = pay(desk)
    assert result["reasons"] == ["audit_unavailable"] and path.read_bytes() == before
    monkeypatch.undo()
    assert "receipt" in desk.authorize(DPOP, cart_id, 1000)


def test_a_record_that_is_too_large_blocks_only_its_own_caller(desk, path):
    with pytest.raises(audit.AuditError):
        append(path, client_id="x" * audit.MAX_LINE_BYTES)
    assert "receipt" in pay(desk)[1]
    assert len(verify(path)) == 1


def test_text_outside_ascii_is_signed_and_escaped(path):
    append(path, 2, client_id="caf\u00e9\u202e\ud800\n")
    assert len(verify(path)) == 2 and path.read_bytes().isascii()


def die_after_the_record(settings, cart_items):
    desk = new_desk(settings)
    write = desk._audit.append
    desk._audit.append = lambda content: (write(content), os._exit(9))
    pay(desk, **cart_items)


def test_a_crash_between_record_and_commit_moves_no_money(settings, path):
    child = multiprocessing.get_context("fork").Process(target=die_after_the_record, args=(settings, {}))
    child.start()
    child.join(30)
    assert child.exitcode == 9
    desk = new_desk(settings)
    assert desk.balance("acct-alice") == 250.0
    (interrupted,) = verify(path)
    assert interrupted["outcome"] == "allow"

    _, result = pay(desk, 20)
    paid = desk._ledger.decision_ids()
    assert paid == [result["receipt"]["decision_id"]]
    assert audit_cli.summarise(verify(path), paid)["spend"][0]["amount_minor"] == 2000  # not 3000


def test_an_unfinished_line_is_replaced_and_its_length_noted(desk, path):
    pay(desk)
    whole = path.read_bytes()
    path.write_bytes(whole + whole[:100])
    assert "receipt" in pay(desk)[1]
    assert [r["dropped_bytes"] for r in verify(path)] == [0, 100]


def test_a_failed_commit_leaves_a_refusal_after_the_allow(desk, path, monkeypatch):
    from aaif_ap2_demo.guard import ledger

    class NoCommit(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql == "COMMIT":
                raise sqlite3.OperationalError("disk full")
            return super().execute(sql, *args)

    monkeypatch.setattr(ledger, "connect", lambda p: sqlite3.connect(p, autocommit=True, factory=NoCommit))
    _, result = pay(desk)
    assert result["reasons"] == ["spend_state_unavailable"]
    allow, deny = verify(path)
    assert (allow["outcome"], deny["outcome"]) == ("allow", "deny")
    assert allow["decision_id"] != deny["decision_id"]
    assert desk.balance("acct-alice") == 250.0


def test_concurrent_writers_make_one_chain(path):
    with ThreadPoolExecutor(8) as threads:
        list(threads.map(lambda _: append(path, 5), range(8)))
    with ProcessPoolExecutor(4, mp_context=multiprocessing.get_context("fork")) as processes:
        list(processes.map(append, [path] * 4, [10] * 4))
    assert [r["seq"] for r in verify(path)] == list(range(1, 81))


# --- the commands ---------------------------------------------------------- #
@pytest.fixture
def run(settings, tmp_path, monkeypatch, capsys):
    key = tmp_path / "server.pem"
    crypto.save_private_key(SERVER, key)
    monkeypatch.setattr(audit_cli, "SERVER_KEY_PATH", key)
    monkeypatch.setenv("AUDIT_LOG_PATH", str(settings.audit_log_path))
    monkeypatch.setenv("GUARD_LEDGER_PATH", str(settings.ledger_path))

    def command(*args):
        cli.main(["audit", *map(str, args)])
        return capsys.readouterr().out

    return command


def test_cli_verify_and_head(desk, path, run, tmp_path):
    pay(desk), pay(desk, 60), pay(desk)
    saved = tmp_path / "head.jws"
    saved.write_text(run("head"))
    out = run("verify", "--head", saved)
    assert "3 records" in out and "matches record 3" in out and "2 payments in the ledger have" in out

    whole = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(whole[:2]))
    with pytest.raises(SystemExit, match="FAILED line 3: records_missing"):
        run("verify", "--head", saved)
    with pytest.raises(SystemExit, match="1 payments in the ledger have no record"):
        run("verify")
    assert "not compared" in run("verify", "--log", path)
    path.write_bytes(whole[0] + whole[2])
    for command in ("verify", "report", "head"):
        with pytest.raises(SystemExit, match="FAILED line 2: sequence_wrong"):
            run(command)


def test_cli_report(desk, run):
    cart_id, _ = pay(desk)
    pay(desk, 15), pay(desk, 60), desk.authorize(DPOP, cart_id, 1000)
    desk.record_call("whoami", DPOP, {}, DPOP)
    got = json.loads(run("report", "--json"))
    assert got["records"] == 5
    assert got["spend"] == [{"payee_id": "m1", "currency": "USD", "amount_minor": 2500, "payments": 2}]
    assert got["spend_source"] == "ledger"
    counts = {(d["outcome"], d["repeated"]): d["count"] for d in got["decisions"]}
    assert counts == {("allow", False): 2, ("allow", True): 1, ("deny", False): 1}
    assert got["guard_latency_ms"]["count"] == 3
    text = run("report")
    assert "25.00 USD" in text and "amount_above_max" in text and AGENT_JKT in text


def test_latency_uses_the_nearest_rank():
    base = audit.build_record(tool="authorize_payment", principal=DPOP, arguments={}, outcome=Outcome.DENY)
    records = [{**base, "guard_duration_us": n * 1000} for n in range(1, 21)]
    assert audit_cli.summarise(records)["guard_latency_ms"] == {"count": 20, "median": 10.5, "p95": 19.0}
