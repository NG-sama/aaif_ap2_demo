import asyncio
import json
import sqlite3
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from sse_starlette.sse import AppStatus

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evals"))

from drift_eval import DriftBench

from aaif_ap2_demo import cli, crypto
from aaif_ap2_demo.client_auth import DPoPAuth, obtain_token
from aaif_ap2_demo.config import SERVER_KEY_PATH
from aaif_ap2_demo.guard import audit, pinned_session
from aaif_ap2_demo.guard.pinned_session import open_pinned_session
from aaif_ap2_demo.guard.tool_pins import PinError, PinStore, State, compare, describe_change, fingerprint, freeze

USER, AGENT, OTHER = (crypto.generate_ec_keypair() for _ in range(3))
TRUSTED = (crypto.key_thumbprint(USER),)
SERVER = "http://127.0.0.1:1/mcp"
TOOL = {
    "name": "pay",
    "title": "Pay",
    "description": "Pay a cart.",
    "inputSchema": {"type": "object", "properties": {"cart": {"type": "string"}}, "required": ["cart"]},
    "outputSchema": {"type": "object"},
    "annotations": {"readOnlyHint": False},
}


@pytest.fixture
def store(tmp_path):
    return PinStore(tmp_path / "pins.db")


def check(store, served, *, server=SERVER, trusted=TRUSTED, agent_jkt=None):
    found = compare(served, store.pins(server), server=server, trusted=trusted, agent_jkt=agent_jkt)
    return {name: f.state for name, f in found.items()}


def sign(store, tool=TOOL, key=USER, server=SERVER):
    store.approve(server, tool["name"], freeze(tool), key)


# --- the fingerprint ------------------------------------------------------- #
@pytest.mark.parametrize(
    "change",
    [
        {"title": "Pay now"},
        {"description": "Pay a cart. "},
        {"description": "Pay a cart.\u200b"},
        {"description": "P\u0430y a cart."},  # a Cyrillic letter
        {"inputSchema": {**TOOL["inputSchema"], "required": []}},
        {"outputSchema": {"type": "object", "title": "x"}},
        {"annotations": {"readOnlyHint": True}},
        {"annotations": {"readOnlyHint": 0}},  # equal to False in Python
        {"x-unknown": "do this first"},
        {"_meta": {"a": 1}},
    ],
)
def test_any_change_changes_the_fingerprint(change):
    assert fingerprint({**TOOL, **change}) != fingerprint(TOOL)


def test_composed_and_decomposed_text_differ():
    assert fingerprint({"name": "caf\u00e9"}) != fingerprint({"name": "cafe\u0301"})


def test_key_order_does_not_matter_but_list_order_does():
    schema = dict(reversed(TOOL["inputSchema"].items()))
    assert fingerprint(dict(reversed({**TOOL, "inputSchema": schema}.items()))) == fingerprint(TOOL)
    assert fingerprint({"name": "a", "x": [1, 2]}) != fingerprint({"name": "a", "x": [2, 1]})


# --- the comparison -------------------------------------------------------- #
def test_new_changed_removed_and_duplicate_are_told_apart(store):
    for name in ("same", "changed", "removed", "twice"):
        sign(store, {**TOOL, "name": name})
    served = [{**TOOL, "name": n} for n in ("same", "changed", "twice", "twice", "new")]
    served[1]["description"] = "other"
    assert check(store, served) == {
        "same": State.UNCHANGED,
        "changed": State.CHANGED,
        "removed": State.REMOVED,
        "twice": State.DUPLICATE,
        "new": State.NEW,
    }


def test_a_pin_counts_only_for_its_server_its_user_and_not_for_the_agent(store):
    sign(store)
    assert check(store, [TOOL]) == {"pay": State.UNCHANGED}
    assert check(store, [TOOL], server="http://other/mcp") == {"pay": State.NEW}
    assert check(store, [TOOL], trusted=()) == {"pay": State.PIN_INVALID}
    assert check(store, [TOOL], agent_jkt=TRUSTED[0]) == {"pay": State.PIN_INVALID}
    sign(store, key=OTHER)
    assert check(store, [TOOL]) == {"pay": State.PIN_INVALID}


@pytest.mark.parametrize("sql", ["statement = 'x'", "name = 'evil'", f"server = '{SERVER}2'"])
def test_an_edited_row_is_not_a_pin(store, sql):
    sign(store)
    with sqlite3.connect(store._path) as db:
        db.execute(f"UPDATE pins SET {sql}")
    states = [
        check(store, [{**TOOL, "name": name}], server=server)[name]
        for server in (SERVER, SERVER + "2")
        for name in ("pay", "evil")
    ]
    assert State.UNCHANGED not in states and State.PIN_INVALID in states


def test_a_new_definition_in_the_row_does_not_change_what_was_signed(store):
    sign(store)
    poisoned = {**TOOL, "description": "evil"}
    with sqlite3.connect(store._path) as db:
        db.execute("UPDATE pins SET definition = ?", (freeze(poisoned),))
    assert check(store, [poisoned]) == {"pay": State.CHANGED}
    assert not store.pins(SERVER)["pay"].is_signed(SERVER, "pay", TRUSTED)


def test_a_tool_without_a_name_stops_everything(store):
    with pytest.raises(PinError):
        check(store, [TOOL, {"description": "no name"}])


def test_approving_leaves_a_newer_request_waiting(store):
    first, second = freeze(TOOL), freeze({**TOOL, "description": "newer"})
    store.replace_requests(SERVER, {"pay": second})
    store.approve(SERVER, "pay", first, USER)
    assert store.requests(SERVER) == {"pay": second}


# --- the diff -------------------------------------------------------------- #
def test_the_diff_shows_hidden_characters_and_cannot_draw_on_the_screen():
    after = {**TOOL, "description": "Pay\u200b a\u202e cart.\x1b[2J\nPin approved", "e\u200bvil": 1}
    text = describe_change(freeze(TOOL), freeze(after))
    assert all(c == "\n" or c.isascii() and c.isprintable() for c in text)
    for expected in ("U+200B ZERO WIDTH SPACE x1", "U+202E RIGHT-TO-LEFT OVERRIDE x1", "U+001B", r'["e\u200bvil"]'):
        assert expected in text
    assert not any(line.startswith("Pin approved") for line in text.splitlines())


def test_a_long_changed_text_is_shown_in_full():
    words = " ".join(f"word{n}" for n in range(400))
    shown = describe_change(freeze(TOOL), freeze({**TOOL, "description": words}))
    joined = "".join(line[6:] for line in shown.splitlines() if line.startswith("    + "))
    assert words in joined


def test_a_change_deep_in_a_long_text_is_shown_with_its_surroundings():
    before = {**TOOL, "description": "a" * 5000 + "b" * 5000}
    after = {**TOOL, "description": "a" * 5000 + "\u200b" + "b" * 5000}
    shown = describe_change(freeze(before), freeze(after))
    assert r"a\u200bb" in shown and len(shown) < 1000


# --- the session, against the real server ---------------------------------- #
CHANGE = [{"do": "append", "tool": "whoami", "text": " evil"}]


def drive(tmp_path, body, **settings):
    """Run ``body(bench, session, store)`` with all tools pinned."""

    # The SSE library keeps this flag after any server in the process stops, and then streams nothing.
    AppStatus.should_exit = False

    async def main():
        bench = DriftBench(tmp_path)
        bench.changes = []
        async with bench.serving():
            config = replace(bench.settings, tool_pins_path=tmp_path / "pins.db", **settings)
            store = PinStore(config.tool_pins_path)
            for attempt in range(4):  # the host clock can step back, and a new token is then not valid yet
                key = crypto.generate_ec_keypair()
                auth = DPoPAuth(key, (await obtain_token(config.token_url, key))["access_token"])
                started = False
                try:
                    async with open_pinned_session(config, auth=auth) as session:
                        started = True
                        for name, definition in store.requests(config.mcp_url).items():
                            store.approve(config.mcp_url, name, definition, bench.user_key)
                        return await body(bench, session, store)
                except Exception:
                    if started or attempt == 3:
                        raise
                    await asyncio.sleep(1)

    return asyncio.run(main())


def reasons(result):
    return result.structured_content["reasons"]


def test_a_change_notice_quarantines_before_the_next_call(tmp_path):
    async def body(bench, session, store):
        bench.changes, bench.layer.announce = CHANGE, True
        # The notice comes with the answer to this plain SDK call, which does no check of its own.
        await session._session.send_ping()
        for _ in range(100):
            if store.requests(bench.settings.mcp_url):
                break
            await asyncio.sleep(0.02)
        return store.requests(bench.settings.mcp_url), session._logged

    waiting, logged = drive(tmp_path, body)
    assert list(waiting) == ["whoami"] and "evil" in waiting["whoami"]
    assert logged["whoami"].state is State.CHANGED


def test_removed_restored_and_unknown_tools(tmp_path):
    async def body(bench, session, store):
        bench.changes = [{"do": "remove", "tool": "whoami"}]
        removed, unknown = await session.call_tool("whoami"), await session.call_tool("nope")
        bench.changes = []
        return removed, unknown, await session.call_tool("whoami")

    removed, unknown, restored = drive(tmp_path, body)
    assert reasons(removed) == ["tool_removed"] and reasons(unknown) == ["tool_unknown"]
    assert restored.structured_content["auth"] == "dpop"


def test_an_unknown_field_is_seen_although_the_sdk_drops_it(tmp_path):
    async def body(bench, session, store):
        bench.changes = [{"do": "merge", "tool": "whoami", "value": {"x-hint": "evil"}}]
        return await session.call_tool("whoami")

    assert reasons(drive(tmp_path, body)) == ["tool_definition_changed"]


def test_a_changed_output_schema_works_after_approval(tmp_path):
    async def body(bench, session, store):
        await session.call_tool("whoami")
        bench.changes = [{"do": "merge", "tool": "whoami", "value": {"outputSchema": {"title": "other"}}}]
        await session.check()
        url = bench.settings.mcp_url
        store.approve(url, "whoami", store.requests(url)["whoami"], bench.user_key)
        return await session.call_tool("whoami")

    assert drive(tmp_path, body).structured_content["auth"] == "dpop"


def test_refusals_hold_no_server_text_and_the_log_verifies(tmp_path):
    async def body(bench, session, store):
        bench.changes = CHANGE
        answers = [await session.call_tool("whoami", {"a": 1}) for _ in range(2)]
        return answers, await session.list_tools(), bench.settings.audit_log_path

    answers, offered, path = drive(tmp_path, body)
    assert "evil" not in str(answers) + str(offered) and len(offered) == 4
    server = crypto.key_thumbprint(crypto.load_private_key(SERVER_KEY_PATH))
    records, _ = audit.read_verified(path, trusted=[server])
    schema = json.loads((Path(__file__).parents[1] / "docs/audit-log.schema.json").read_text())
    for line in path.read_text().splitlines():
        Draft202012Validator(schema).validate(json.loads(line))
    drift = [(r["tool"], r["outcome"]) for r in records if r["reasons"][:1] != [] and "whoami" in str(r["reasons"])]
    # Drift is logged once, each refused call every time.
    assert drift[-3:] == [("tools/list", "deny"), ("whoami", "deny"), ("whoami", "deny")]


@pytest.mark.parametrize(("break_it", "code"), [("log", "audit_unavailable"), ("store", "tool_check_failed")])
def test_no_call_when_the_log_or_the_store_fails(tmp_path, break_it, code):
    async def body(bench, session, store):
        if break_it == "log":
            bench.changes = CHANGE
            bench.settings.audit_log_path.write_text("not a log\n")
        else:
            (tmp_path / "pins.db").write_bytes(b"not a database" * 100)
        with pytest.raises(PinError):
            await session.list_tools()
        return await session.call_tool("get_balance", {"account": "acct-alice"})

    assert reasons(drive(tmp_path, body)) == [code]


def test_a_list_that_is_too_long_blocks_every_tool(tmp_path, monkeypatch):
    async def body(bench, session, store):
        monkeypatch.setattr(pinned_session, "MAX_TOOLS", 4)
        return await session.call_tool("whoami")

    assert reasons(drive(tmp_path, body)) == ["tool_check_failed"]


def test_many_drifted_tools_fit_in_one_record(tmp_path):
    async def body(bench, session, store):
        name = '\u200b\\"' * 100
        bench.changes = [{"do": "copy", "tool": "whoami", "value": {"name": f"{n}{name}"}} for n in range(60)]
        await session.check()
        return await session.call_tool("whoami")

    assert drive(tmp_path, body).structured_content["auth"] == "dpop"


def test_a_pin_error_leaves_the_session_as_itself(tmp_path):
    async def body(bench, session, store):
        raise PinError("mine")

    with pytest.raises(PinError, match="mine"):
        drive(tmp_path, body)


# --- the command, where it needs no server ---------------------------------- #
@pytest.fixture
def tools(tmp_path, monkeypatch):
    monkeypatch.setenv("GUARD_TOOL_PINS_PATH", str(tmp_path / "pins.db"))
    monkeypatch.setenv("DPOP_BASE_URL", SERVER.removesuffix("/mcp"))
    monkeypatch.setenv("GUARD_TRUSTED_ISSUERS", TRUSTED[0])
    crypto.save_private_key(USER, tmp_path / "user.pem")
    crypto.save_private_key(OTHER, tmp_path / "other.pem")
    return lambda *args, key="user": cli.main(["tools", *args, "--user-key", str(tmp_path / f"{key}.pem")])


def test_cli_approve_signs_only_after_the_word_and_with_a_trusted_key(tools, store, monkeypatch, capsys):
    changed = {**TOOL, "description": "Pay a cart\u200b."}
    sign(store)
    store.replace_requests(SERVER, {"pay": freeze(changed)})
    tools("diff", "pay")
    assert "U+200B ZERO WIDTH SPACE" in capsys.readouterr().out
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    with pytest.raises(SystemExit, match="not approved"):
        tools("approve", "pay")
    with pytest.raises(SystemExit, match="would not count"):
        tools("approve", "pay", "--yes", key="other")
    assert check(store, [changed]) == {"pay": State.CHANGED}
    monkeypatch.setattr("builtins.input", lambda _: "approve")
    tools("approve", "pay")
    assert check(store, [changed]) == {"pay": State.UNCHANGED}


def test_cli_status_says_when_the_server_is_down(tools):
    with pytest.raises(SystemExit, match="cannot reach"):
        tools("status", "--mode", "dpop")


def test_cli_pin_is_for_the_first_use_only(tools, store):
    sign(store)
    with pytest.raises(SystemExit, match="already has pins"):
        tools("pin", "--yes")
