"""``dpop-demo mandate create | show | verify | install | agent-key``."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .. import crypto
from ..config import DEV_KEYS_DIR, load_settings
from . import mandate, policy
from .enforce import is_thumbprint, mandate_path

USER_KEY_PATH = DEV_KEYS_DIR / "user_mandate_key.pem"
AGENT_KEY_PATH = DEV_KEYS_DIR / "client_key.pem"  # the key the demo client signs DPoP proofs with


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser("mandate", help="create, show or verify a signed spending mandate")
    actions = parser.add_subparsers(dest="action", required=True)

    create = actions.add_parser("create", help="sign limits with the user key and print the mandate")
    create.add_argument("--user-key", type=Path, default=USER_KEY_PATH, help="created if missing")
    agent = create.add_mutually_exclusive_group()
    agent.add_argument("--agent-key", type=Path, default=AGENT_KEY_PATH, help="created if missing")
    agent.add_argument("--agent-jkt", help="agent key thumbprint, instead of a key file")
    create.add_argument("--ttl", type=int, default=3600, help="lifetime in seconds")
    create.add_argument("--currency", required=True)
    create.add_argument("--max", type=int, required=True, help="cap per payment; all amounts are minor units (cents)")
    create.add_argument("--min", type=int)
    create.add_argument("--budget", type=int, help="cap on the total, needed with --frequency")
    create.add_argument("--frequency", choices=policy.FREQUENCIES, help="allow reuse; without it the mandate pays once")
    create.add_argument("--max-occurrences", type=int)
    create.add_argument("--payee", action="append", default=[], metavar="ID=NAME")
    create.add_argument("--not-before", metavar="ISO8601")
    create.add_argument("--not-after", metavar="ISO8601")
    create.add_argument("--approval-above", type=int, help="larger payments wait for a person")
    create.add_argument(
        "--approval-period",
        type=int,
        metavar="SECONDS",
        help="count everything paid without approval in this period, not only one payment; at most 31 days",
    )
    create.add_argument("--block-mcc", action="append", default=[], metavar="MCC")
    create.add_argument("--install", action="store_true", help="write it where the server looks, replacing any other")

    agent_key = actions.add_parser("agent-key", help="print the thumbprint of the demo client's key")
    agent_key.add_argument("--agent-key", type=Path, default=AGENT_KEY_PATH, help="created if missing")

    show = actions.add_parser("show", help="print the contents WITHOUT checking the signature")
    verify = actions.add_parser("verify", help="check signature, issuer, times and constraints")
    install = actions.add_parser("install", help="put a mandate that was signed elsewhere where the server looks")
    install.add_argument(
        "--trust",
        action="append",
        required=True,
        metavar="JKT",
        help="the thumbprint shown on the user's device; write --trust=JKT, because it can start with a dash",
    )
    for p in (show, verify, install):
        p.add_argument("file", type=Path, help="file holding the mandate")
    verify.add_argument("--user-key", type=Path, default=USER_KEY_PATH, help="trust this key")
    verify.add_argument("--trust", action="append", metavar="JKT", help="trust these thumbprints instead")


def run(args: argparse.Namespace) -> None:
    try:
        actions = {"create": _create, "show": _show, "verify": _verify, "install": _install, "agent-key": _agent_key}
        actions[args.action](args)
    except (OSError, ValueError) as exc:
        sys.exit(f"error: {exc}")


def _create(args: argparse.Namespace) -> None:
    constraints = _constraints(args)
    _require_enforceable(constraints)
    agent_jkt = args.agent_jkt or crypto.key_thumbprint(crypto.load_or_create_private_key(args.agent_key))
    user_key = crypto.load_or_create_private_key(args.user_key)
    token = mandate.create_mandate(
        user_key=user_key, agent_jkt=agent_jkt, constraints=constraints, ttl_seconds=args.ttl
    )
    if not args.install:
        print(token)
        return
    _write(token, agent_jkt, crypto.key_thumbprint(user_key))


def _agent_key(args: argparse.Namespace) -> None:
    print(crypto.key_thumbprint(crypto.load_or_create_private_key(args.agent_key)))


def _install(args: argparse.Namespace) -> None:
    token = args.file.read_text(encoding="ascii").strip()
    got = mandate.verify_mandate(token, trusted_issuers=args.trust)
    _require_enforceable(got.constraints)
    _write(token, got.agent_jkt, got.issuer_jkt)


def _write(token: str, agent_jkt: str, issuer_jkt: str) -> None:
    if not is_thumbprint(agent_jkt):  # it becomes a file name
        raise ValueError("the mandate does not name an agent key thumbprint")
    path = mandate_path(load_settings().guard_mandate_dir, agent_jkt)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(token + "\n")
    print(f"installed {path}\nGUARD_TRUSTED_ISSUERS={issuer_jkt}")


def _show(args: argparse.Namespace) -> None:
    parts = args.file.read_text().strip().split(".")
    if len(parts) != 3:
        raise ValueError("not a compact JWS")
    header, claims = (json.loads(crypto.b64u_decode(p)) for p in parts[:2])
    print(json.dumps({"verified": False, "header": header, "claims": claims}, indent=2))


def _verify(args: argparse.Namespace) -> None:
    trusted = args.trust or [crypto.key_thumbprint(crypto.load_private_key(args.user_key))]
    got = mandate.verify_mandate(args.file.read_text().strip(), trusted_issuers=trusted)
    _require_enforceable(got.constraints)
    print(json.dumps({"verified": True, **asdict(got)}, indent=2))


def _require_enforceable(constraints: Any) -> None:
    if errors := policy.constraint_errors(constraints):
        raise ValueError("; ".join(f"{e.code} ({e.constraint}): {e.detail}" for e in errors))


def _constraints(args: argparse.Namespace) -> list[dict[str, Any]]:
    """Turn flags into constraints. A flag that was not given adds nothing."""

    def fields(**values: Any) -> dict[str, Any]:
        return {k: v for k, v in values.items() if v is not None}

    out = [{"type": policy.AMOUNT_RANGE, "currency": args.currency, "max": args.max, **fields(min=args.min)}]
    if args.budget is not None:
        out.append({"type": policy.BUDGET, "currency": args.currency, "max": args.budget})
    if args.frequency:
        extra = fields(max_occurrences=args.max_occurrences)
        out.append({"type": policy.AGENT_RECURRENCE, "frequency": args.frequency, **extra})
    elif args.max_occurrences is not None:
        raise ValueError("--max-occurrences needs --frequency")
    if args.payee:
        pairs = [p.partition("=") for p in args.payee]
        if not all(pid and name for pid, _, name in pairs):
            raise ValueError("--payee must be ID=NAME")
        out.append({"type": policy.ALLOWED_PAYEES, "allowed": [{"id": pid, "name": name} for pid, _, name in pairs]})
    if window := fields(not_before=args.not_before, not_after=args.not_after):
        out.append({"type": policy.EXECUTION_DATE, **window})
    if args.approval_above is not None:
        threshold = {"type": policy.APPROVAL_THRESHOLD, "currency": args.currency, "above": args.approval_above}
        out.append({**threshold, **fields(period_seconds=args.approval_period)})
    elif args.approval_period is not None:
        raise ValueError("--approval-period needs --approval-above")
    if args.block_mcc:
        out.append({"type": policy.BLOCKED_CATEGORIES, "blocked": args.block_mcc})
    return out
