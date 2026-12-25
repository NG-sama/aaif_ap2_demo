"""``dpop-demo audit verify | report | head``: check the decision log, and read it."""

from __future__ import annotations

import argparse
import json
import math
import sqlite3
import statistics
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from .. import crypto
from ..config import SERVER_KEY_PATH, load_settings
from . import audit
from .approvals_cli import money, quoted
from .ledger import Ledger
from .policy import Outcome


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser("audit", help="check or summarise the signed decision log")
    actions = parser.add_subparsers(dest="action", required=True)
    verify = actions.add_parser("verify", help="find the first line that was changed, removed, moved or added")
    verify.add_argument("--head", type=Path, metavar="FILE", help="a saved `audit head`, to find lines cut off the end")
    report = actions.add_parser("report", help="decisions, spending and guard latency, from a log that verifies")
    report.add_argument("--json", action="store_true")
    head = actions.add_parser("head", help="print a signed statement of where the log ends; keep it on another host")
    for p in (verify, report, head):
        p.add_argument("--log", type=Path, help="default: AUDIT_LOG_PATH")
        p.add_argument("--trust", action="append", metavar="JKT", help="server key thumbprint; default: the local key")
    for p in (verify, report):
        p.add_argument("--ledger", type=Path, help="compare with these payments; default: the server's, without --log")


def run(args: argparse.Namespace) -> None:
    try:
        path = args.log or load_settings().audit_log_path
        trusted = args.trust or [crypto.key_thumbprint(crypto.load_private_key(SERVER_KEY_PATH))]
        # Read the payments first. A payment's line is written before it, so every one read here has its line.
        paid = _paid_decisions(args) if args.action != "head" else None
        records, heads = audit.read_verified(path, trusted=trusted)
        {"verify": _verify, "report": _report, "head": _head}[args.action](args, records, heads, trusted, paid)
    except audit.BadLine as exc:
        sys.exit(f"FAILED {exc}")
    except (OSError, ValueError, sqlite3.Error) as exc:
        sys.exit(f"error: {exc}")


def _paid_decisions(args: argparse.Namespace) -> list[str | None] | None:
    path = args.ledger or (None if args.log else load_settings().ledger_path)
    if path is None or not (path.exists() or args.ledger):
        return None
    if not path.exists():  # opening it would create an empty one
        raise ValueError(f"there is no ledger at {path}")
    return Ledger(path).decision_ids()


def _verify(args: argparse.Namespace, records: list, heads: list, trusted: list, paid: list | None) -> None:
    print(f"OK {len(records)} records: signatures, order and chain are intact")
    if args.head:
        head = audit.check_head(args.head.read_text(encoding="ascii").strip(), heads, trusted=trusted)
        print(f"OK the saved head matches record {head.seq}")
    else:
        print("note: lines cut off the end cannot be seen without a saved head (--head)")
    if paid is None:
        print("note: not compared with a payment ledger")
        return
    allowed = {r["decision_id"] for r in _payments(records)}
    if missing := [d for d in paid if d is not None and d not in allowed]:
        raise ValueError(f"{len(missing)} payments in the ledger have no record here, first {missing[0]}")
    print(f"OK {len(paid) - paid.count(None)} payments in the ledger have their record")
    if older := paid.count(None):
        print(f"note: {older} payments are older than the log")
    if unpaid := len(allowed - set(paid)):
        print(f"note: {unpaid} allowed payments are not in the ledger, so they moved no money there")


def _head(args: argparse.Namespace, records: list, heads: list, trusted: list, paid: None) -> None:
    if not heads:
        raise ValueError("the log is empty")
    print(audit.signed_head(heads[-1], crypto.load_private_key(SERVER_KEY_PATH)))


def _report(args: argparse.Namespace, records: list, heads: list, trusted: list, paid: list | None) -> None:
    summary = summarise(records, paid)
    print(json.dumps(summary, indent=2) if args.json else _as_text(summary))


def _payments(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Records that allowed a new payment."""
    return [
        r
        for r in records
        if r["tool"] == "authorize_payment" and r["outcome"] == Outcome.ALLOW.value and not r["repeated"]
    ]


def summarise(records: list[dict[str, Any]], paid: list[str | None] | None = None) -> dict[str, Any]:
    """``paid`` holds the ledger's decision ids. Without it, spending counts what was allowed."""
    asked = [r for r in records if r["tool"] == "authorize_payment"]
    # The key names the agent. Without a proven key, the client id is all there is.
    decisions = Counter(
        (
            r["agent"]["jkt"] or r["agent"]["client_id"] or "",
            r["outcome"],
            r["repeated"],
            tuple(dict.fromkeys(x["code"] for x in r["reasons"])),
        )
        for r in asked
    )
    payments = [r for r in _payments(records) if paid is None or r["decision_id"] in paid]
    totals: Counter = Counter()
    counts: Counter = Counter()
    for r in payments:
        totals[r["payee_id"], r["currency"]] += r["amount_minor"]
        counts[r["payee_id"], r["currency"]] += 1
    # A repeat only looks up a receipt, so it would make the guard look faster than it is.
    times = sorted(r["guard_duration_us"] for r in asked if r["guard_duration_us"] is not None and not r["repeated"])
    return {
        "records": len(records),
        "decisions": [
            {"agent": agent, "outcome": outcome, "repeated": repeated, "reasons": list(codes), "count": n}
            for (agent, outcome, repeated, codes), n in sorted(decisions.items())
        ],
        "spend_source": "log" if paid is None else "ledger",
        "spend": [
            {"payee_id": payee, "currency": currency, "amount_minor": total, "payments": counts[payee, currency]}
            for (payee, currency), total in sorted(totals.items(), key=lambda kv: (kv[0][0] or "", kv[0][1]))
        ],
        "guard_latency_ms": {
            "count": len(times),
            "median": statistics.median(times) / 1000 if times else None,
            "p95": times[math.ceil(0.95 * len(times)) - 1] / 1000 if times else None,  # nearest rank
        },
    }


def _as_text(summary: dict[str, Any]) -> str:
    lines = [f"{summary['records']} records", "", "Payment decisions"]
    for d in summary["decisions"]:
        why = ", ".join(d["reasons"]) or ("repeat, same receipt" if d["repeated"] else "-")
        lines.append(f"  {d['count']:>5}  {d['outcome']:<14}  {quoted(d['agent'], 43)}  {why}")
    compared = summary["spend_source"] == "ledger"
    lines += ["", "Paid, by payee" if compared else "Allowed, by payee (not compared with a ledger)"]
    for s in summary["spend"]:
        payee = quoted(s["payee_id"]) if s["payee_id"] else "(no payee)"
        lines.append(f"  {money(s['amount_minor'], s['currency']):>14}  {payee}  {s['payments']} payments")
    latency = summary["guard_latency_ms"]
    if latency["count"]:
        lines += [
            "",
            f"Guard latency  median {latency['median']:.2f} ms, p95 {latency['p95']:.2f} ms, n={latency['count']}",
        ]
    return "\n".join(lines)
