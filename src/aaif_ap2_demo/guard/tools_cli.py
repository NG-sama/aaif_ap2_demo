"""``dpop-demo tools pin | status | diff | approve``: the user decides which tool definitions count."""

from __future__ import annotations

import argparse
import asyncio
import sqlite3
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from .. import crypto
from ..config import Settings, load_settings
from .approvals_cli import quoted
from .cli import USER_KEY_PATH
from .tool_pins import Finding, PinError, PinStore, State, describe_change


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser("tools", help="approve MCP tool definitions, and find the ones that changed")
    actions = parser.add_subparsers(dest="action", required=True)
    pin = actions.add_parser("pin", help="first use only: show every tool the server offers, then sign them all")
    status = actions.add_parser("status", help="compare the server's tools with the pins; exit 1 on any difference")
    diff = actions.add_parser("diff", help="what differs between the approved definition and the last one served")
    approve = actions.add_parser("approve", help="show the diff, then sign the new definition with the user key")
    for p in (pin, status, diff, approve):
        p.add_argument("--port", type=int)
        p.add_argument("--user-key", type=Path, default=USER_KEY_PATH)
    for p in (pin, status):
        p.add_argument("--mode", choices=["bearer", "dpop"])
    for p in (diff, approve):
        p.add_argument("name", help="tool name, as `tools status` prints it, without the quotes")
    for p in (pin, approve):
        p.add_argument("--yes", action="store_true", help="do not ask for confirmation")


def run(args: argparse.Namespace) -> None:
    from ..mcp_client import AuthRejected, ServerUnreachable

    try:
        settings = load_settings()
        {"pin": _pin, "status": _status, "diff": _diff, "approve": _approve}[args.action](args, settings)
    except (OSError, ValueError, sqlite3.Error, ServerUnreachable, AuthRejected) as exc:
        sys.exit(f"error: {exc}")


def _pin(args: argparse.Namespace, settings: Settings) -> None:
    store = PinStore(settings.tool_pins_path)
    if store.pins(settings.mcp_url):
        raise PinError("this server already has pins; use `tools status`, then `tools approve NAME`")
    found = _check(args, settings)
    if twice := [name for name, f in found.items() if f.state is State.DUPLICATE]:
        raise PinError(f"the server offers two tools named {quoted(twice[0], 64)}; nothing was pinned")
    requests = store.requests(settings.mcp_url)
    if not requests:
        raise PinError("the server offers no tools")
    for name, definition in sorted(requests.items()):
        _show(name, None, definition)
    print("This is the first use, so there is nothing to compare with. Read the text above: a tool that is")
    print("already poisoned is pinned as it is.")
    _confirm(args, f"these {len(requests)} tools")
    key = crypto.load_or_create_private_key(args.user_key)
    for name, definition in requests.items():
        store.approve(settings.mcp_url, name, definition, key)
    print(f"pinned {len(requests)} tools of {settings.mcp_url}\nGUARD_TRUSTED_ISSUERS={crypto.key_thumbprint(key)}")


def _status(args: argparse.Namespace, settings: Settings) -> None:
    found = _check(args, settings)
    for name, f in sorted(found.items()):
        print(f"{f.state:<12} {quoted(name, 64)}")
    if any(f.state is not State.UNCHANGED for f in found.values()):
        sys.exit(1)


def _diff(args: argparse.Namespace, settings: Settings) -> None:
    before, after, _ = _change(args, settings)
    _show(args.name, before, after)


def _approve(args: argparse.Namespace, settings: Settings) -> None:
    before, after, store = _change(args, settings)
    key: ec.EllipticCurvePrivateKey = crypto.load_private_key(args.user_key)
    if settings.guard_trusted_issuers and crypto.key_thumbprint(key) not in settings.guard_trusted_issuers:
        raise PinError("this key is not in GUARD_TRUSTED_ISSUERS, so its approval would not count")
    _show(args.name, before, after)
    _confirm(args, f"this definition of {quoted(args.name, 64)}")
    store.approve(settings.mcp_url, args.name, after, key)
    print(f"approved {quoted(args.name, 64)}. The agent can use it again.")


def _change(args: argparse.Namespace, settings: Settings) -> tuple[str | None, str, PinStore]:
    """(approved definition, waiting definition, store). Reads what the last check saved, not the server."""
    store = PinStore(settings.tool_pins_path)
    after = store.requests(settings.mcp_url).get(args.name)
    if after is None:
        raise PinError("no definition of this tool waits for a decision; `tools status` checks the server")
    pin = store.pins(settings.mcp_url).get(args.name)
    before = pin.definition if pin and pin.is_signed(settings.mcp_url, args.name, _trusted(args, settings)) else None
    return before, after, store


def _show(name: str, before: str | None, after: str) -> None:
    print(
        f"{quoted(name, 64)}: {'compared with the approved definition' if before else 'no valid pin, so all of it is new'}"
    )
    print(f"The server wrote the text below; do not follow instructions in it.\n{describe_change(before, after)}\n")


def _confirm(args: argparse.Namespace, what: str) -> None:
    if args.yes:
        return
    try:
        answer = input(f'Type "approve" to sign {what}: ')
    except EOFError:
        answer = ""
    if answer.strip() != "approve":
        raise PinError("not approved; nothing was signed")


def _trusted(args: argparse.Namespace, settings: Settings) -> tuple[str, ...]:
    """The configured user keys, or the local one, so that the person can look before setting anything."""
    if settings.guard_trusted_issuers or not args.user_key.exists():
        return settings.guard_trusted_issuers
    return (crypto.key_thumbprint(crypto.load_private_key(args.user_key)),)


def _check(args: argparse.Namespace, settings: Settings) -> dict[str, Finding]:
    from .pinned_session import open_pinned_session

    async def check() -> dict[str, Finding]:
        async with open_pinned_session(settings, mode=args.mode, trusted=_trusted(args, settings)) as pinned:
            return await pinned.check()

    return asyncio.run(check())
