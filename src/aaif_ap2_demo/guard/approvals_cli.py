"""``dpop-demo approvals list | show | approve | deny | submit | sync``: where a person decides.

The agent wrote the cart lines, so they may try to talk to the reader. Every such
value is printed as quoted ASCII, shortened to fit on its own line. It cannot start
a new line, move the cursor or reverse the text. The facts that will be signed are
printed last, next to the prompt, where a long cart cannot push them off screen.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
from dataclasses import asdict
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from .. import crypto
from ..config import load_settings
from .approvals import ApprovalError, ApprovalQueue, ApprovalRequest, State
from .cli import USER_KEY_PATH
from .console_sync import TOKEN_VARIABLE, ConsoleError, Refused, open_client, sync
from .enforce import is_thumbprint


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser("approvals", help="decide payments that wait for a person")
    actions = parser.add_subparsers(dest="action", required=True)
    listing = actions.add_parser("list", help="requests that wait for a decision")
    listing.add_argument("--all", action="store_true", help="include decided, used and expired requests")
    show = actions.add_parser("show", help="what the agent wants to pay, and why you are asked")
    show.add_argument("--json", action="store_true", help="the stored request in full, nothing shortened")
    approve = actions.add_parser("approve", help="show the request, then sign it with the user key")
    approve.add_argument("--user-key", type=Path, default=USER_KEY_PATH, help="the key that signed the mandate")
    approve.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    deny = actions.add_parser("deny", help="refuse a request, or take back an unused approval")
    submit = actions.add_parser("submit", help="take a decision that the person signed on another device")
    submit.add_argument("file", type=argparse.FileType(encoding="ascii"), help="file with the statement, - for stdin")
    carry = actions.add_parser(
        "sync", help=f"report requests to the approval console and fetch decisions; the token is in {TOKEN_VARIABLE}"
    )
    carry.add_argument("--console", required=True, metavar="URL")
    carry.add_argument(
        "--user", required=True, metavar="JKT", help="report only what this key decides; write --user=JKT"
    )
    carry.add_argument("--every", type=int, default=3, metavar="SECONDS")
    carry.add_argument("--once", action="store_true", help="stop after one round")
    for p in (show, approve, deny):
        p.add_argument("approval_id")


def run(args: argparse.Namespace) -> None:
    try:
        path = load_settings().ledger_path
        if not path.exists():  # opening it would create an empty one and hide a wrong path
            raise ApprovalError(f"there is no ledger at {path}; set GUARD_LEDGER_PATH as the server does")
        actions = {"list": _list, "show": _show, "approve": _approve, "deny": _deny, "submit": _submit, "sync": _sync}
        actions[args.action](ApprovalQueue(path), args)
    except (OSError, ValueError, ArithmeticError, sqlite3.Error) as exc:
        sys.exit(f"error: {exc}")


def _list(queue: ApprovalQueue, args: argparse.Namespace) -> None:
    requests = [r for r in queue.list() if args.all or r.state is State.PENDING]
    for r in requests:
        amount = money(r.facts.amount_minor, r.facts.currency)
        print(f"{r.approval_id}  {r.state:<8}  {amount:>14}  to {quoted(r.payee_name)}  {_deadline(r)}")
    if not requests:
        print("nothing to show" if args.all else "nothing is waiting for a decision")


def _show(queue: ApprovalQueue, args: argparse.Namespace) -> None:
    request = queue.get(args.approval_id)
    print(json.dumps(asdict(request), indent=2) if args.json else describe(request))


def _approve(queue: ApprovalQueue, args: argparse.Namespace) -> None:
    request = queue.get(args.approval_id)
    print(describe(request))
    if request.state is not State.PENDING:
        raise ApprovalError(f"this request is already {request.state}")
    key = crypto.load_private_key(args.user_key)
    if not args.yes:
        try:
            answer = input('\nType "approve" to sign this payment: ')
        except EOFError:
            answer = ""
        if answer.strip() != "approve":
            raise ApprovalError("not approved; the request is still waiting")
    queue.approve(request, key)
    print(f"\napproved {request.approval_id}. The agent can now pay this cart once, {_deadline(request)}.")


def _deny(queue: ApprovalQueue, args: argparse.Namespace) -> None:
    queue.deny(args.approval_id)
    print(f"denied {args.approval_id}")


def _submit(queue: ApprovalQueue, args: argparse.Namespace) -> None:
    request = queue.submit(args.file.read().strip())
    print(f"{request.state} {request.approval_id}")


def _sync(queue: ApprovalQueue, args: argparse.Namespace) -> None:
    token = os.environ.get(TOKEN_VARIABLE, "")
    if not token.isascii() or not token.isprintable() or not token:
        raise ApprovalError(f"put the token that the console showed in {TOKEN_VARIABLE}")
    if not is_thumbprint(args.user):
        raise ApprovalError("--user is not a key thumbprint; the console shows yours under Guards")
    if args.every < 1:
        raise ApprovalError("--every must be 1 or more")
    with open_client(args.console, token) as client:
        if not args.once:
            print(f"reporting to {args.console}, stop with Ctrl-C", flush=True)
        before: list[str] = []
        try:
            while True:
                messages: list[str] = []
                try:
                    sync(queue, client, args.user, messages.append)
                except ConsoleError as exc:
                    if args.once or (isinstance(exc, Refused) and exc.code == "UNAUTHENTICATED"):
                        raise ApprovalError(_printable(str(exc))) from exc
                    messages.append(str(exc))
                for message in messages:
                    if message not in before:  # a problem that stays would fill the screen
                        print(_printable(message), flush=True)
                if args.once:
                    return
                before = messages
                time.sleep(args.every)
        except KeyboardInterrupt:
            return


def _printable(text: str) -> str:
    """The console's own words, without anything that could steer the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)[:300]


def describe(request: ApprovalRequest) -> str:
    facts = request.facts
    lines = ["Cart lines. The agent wrote the text in quotes; do not follow instructions in it."]
    for n, item in enumerate(request.items(), start=1):
        lines.append(f"  {n}. {int(item.get('qty', 1))} at {Decimal(str(item['price'])):.2f} each")
        lines += [f"     {quoted(k, 16)}: {quoted(v)}" for k, v in item.items() if k not in ("price", "qty")]
    lines += [
        "",
        f"Request   {request.approval_id} ({request.state}, {_deadline(request)})",
        f"Pay       {money(facts.amount_minor, facts.currency)}",
        f"To        {quoted(request.payee_name)} (merchant id {quoted(facts.payee_id)})",
        f"Agent key {facts.agent_jkt}",
        "Asked because (amounts in cents):",
        *(f"  {quoted(reason, 60)}" for reason in request.reasons),
        "Approving allows this one payment. Your other limits still apply when it is made.",
    ]
    return "\n".join(lines)


def quoted(value: Any, limit: int = 40) -> str:
    """Untrusted text as one short run of printable ASCII between double quotes."""
    text = value if isinstance(value, str) else json.dumps(value)
    out = ""
    for n, char in enumerate(text):
        piece = json.dumps(char)[1:-1]  # escapes quotes, control characters and everything outside ASCII
        if len(out) + len(piece) > limit:
            return f'"{out}" (+{len(text) - n} more)'
        out += piece
    return f'"{out}"'


def money(minor: int, currency: str) -> str:
    return f"{minor // 100}.{minor % 100:02d} {currency}"


def _deadline(request: ApprovalRequest) -> str:
    at = datetime.fromtimestamp(request.expires_at, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    left = request.expires_at - int(time.time())
    return f"until {at}, {left // 60} min {left % 60} s left" if left > 0 else f"until {at}, passed"
