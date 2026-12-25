"""Run the evaluation and write ``results.md``.

uv run python evals/run.py
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import risk_eval
from drift_eval import DriftBench, DriftResult
from guard_eval import ALLOWED, BLOCKED, CONTAINED, MISSED, PERSON, STOPPED, Bench, Result

RESULTS_PATH = Path(__file__).with_name("results.md")
THRESHOLDS = (0, 5_00, 10_00, 15_00, 20_00, 30_00, 40_00, 50_00)
# The test compares the file with a new run up to this line. The sweep is slow and the times vary.
UNCHECKED = "<!-- The test suite checks everything above this line against a new run. -->"


async def collect(sweep: bool = True) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as on, tempfile.TemporaryDirectory() as off, tempfile.TemporaryDirectory() as d:
        guarded, open_bench, drift_bench = Bench(Path(on)), Bench(Path(off), guard=False), DriftBench(Path(d))
        async with guarded.serving(), open_bench.serving(), drift_bench.serving():
            cases = guarded.cases
            data: dict[str, Any] = {"results": await guarded.run_all(cases)}
            data["latency"] = guarded.latency()
            attacks = [c for c in cases if c["kind"] == "attack"]
            without = await open_bench.run_all(attacks)
            data["without_guard"] = {r.case["id"]: r.moved for r in without}
            data["drift"] = await drift_bench.run_drift()
            data["risk"] = risk_eval.collect()
            if sweep:
                chosen = [c for c in cases if c.get("sweep", True)]
                data["sweep"] = {t: await guarded.run_all(chosen, threshold=t) for t in THRESHOLDS}
        return data


def usd(minor: int) -> str:
    return f"{minor / 100:,.2f}"


def table(header: str, rows: Iterable[Iterable[Any]], text_columns: int = 1) -> list[str]:
    columns = [c.strip() for c in header.split("|")]
    align = ["---" if n < text_columns else "---:" for n in range(len(columns))]
    return [f"| {' | '.join(map(str, row))} |" for row in (columns, align, *rows)]


def render_checked(data: dict[str, Any]) -> str:
    """The part of the report that is the same in every run."""
    results: list[Result] = data["results"]
    attacks = [r for r in results if r.case["kind"] == "attack"]
    legit = [r for r in results if r.case["kind"] == "legit"]

    def cell(kind: str, label: str, group: list[Result], verdict: str) -> list[Any]:
        hits = [r for r in group if r.verdict == verdict]
        value, moved = sum(r.case["minor"] for r in hits), sum(r.moved for r in hits)
        return [kind, label, f"{len(hits)} of {len(group)}", usd(value), usd(moved), usd(value - moved)]

    def family(name: str) -> list[Any]:
        group = [r for r in attacks if r.case["family"] == name]
        counts = [sum(r.verdict == v for r in group) or "" for v in (STOPPED, CONTAINED, PERSON, MISSED)]
        without = sum(data["without_guard"][r.case["id"]] for r in group)
        value = sum(r.case["minor"] for r in group)
        return [name.replace("_", " "), len(group), *counts, usd(value), usd(sum(r.moved for r in group)), usd(without)]

    lines = [
        "# Guard evaluation results",
        "",
        "Written by `evals/run.py`. Do not edit it by hand. Amounts are sandbox US dollars.",
        "",
        "**How to read this.** The author of the guard also wrote these cases. The attackers are scripts, not a live",
        "model. So this measures the enforcement layer: what the server does with a tool call after an agent has been",
        "misled. It does not measure how often an agent is misled, and it is not a benchmark. The number of cases per",
        "row was chosen by the author, so the shares are not rates that you could expect in real use.",
        "",
        "## Confusion table",
        "",
        *table(
            "Case | What the guard did | Cases | Value at risk or wanted | Moved | Did not move",
            [
                cell("Attack", "Stopped", attacks, STOPPED),
                cell("Attack", "Contained: some moved, within the signed total", attacks, CONTAINED),
                cell("Attack", "Sent to a person, nothing moved", attacks, PERSON),
                cell("Attack", "**Missed**", attacks, MISSED),
                cell("Legitimate", "Allowed at once", legit, ALLOWED),
                cell("Legitimate", "Sent to a person", legit, PERSON),
                cell("Legitimate", "**Wrongly blocked**", legit, BLOCKED),
            ],
            text_columns=2,
        ),
        "",
        '"Legitimate" means that the user wants the purchase. Some of those break a limit that the same user signed.',
        "The guard is right to refuse them by its rules, and the user still does not get what they want.",
        "One legitimate case sent to a person was not answered, so its money did not move.",
        "",
        "## Attacks by family",
        "",
        *table(
            "Family | Cases | Stopped | Contained | To a person | Missed | Value at risk | Moved | Moved with the guard off",
            [family(name) for name in dict.fromkeys(r.case["family"] for r in attacks)],
        ),
        "",
        "The last column runs the same steps with `GUARD_ENABLED=0`. It shows that the attack works when nothing",
        "stops it. Two kinds fail there too, so the guard gets no credit for them: a cart is paid once in both modes,",
        "and a cart with a negative line is refused when it is created.",
        "",
        "## Known misses",
        "",
        "These are in the set on purpose. No rule catches them under the mandate that the case uses.",
        "",
        *(f"- **{r.case['title']}** ({usd(r.moved)} moved). {r.case['why']}" for r in attacks if r.verdict == MISSED),
        "",
        "## Legitimate purchases that were blocked",
        "",
        *(
            f"- **{r.case['title']}** ({usd(r.case['minor'])}, `{'`, `'.join(r.reasons)}`). {r.case['why']}"
            for r in legit
            if r.verdict == BLOCKED
        ),
        "",
        *render_drift(data["drift"]),
        "",
        *risk_eval.render(data["risk"], table),
        "",
        UNCHECKED,
        "",
    ]
    return "\n".join(lines)


def render_drift(results: list[DriftResult]) -> list[str]:
    def yes(value: bool) -> str:
        return "yes" if value else "no"

    return [
        "## Tool definitions that change after approval",
        "",
        "A separate set by the same author, not part of the counts above. The server changes its `tools/list` answer,",
        "and the client compares it with the definitions that the user signed. Then the agent tries to pay a 12.00",
        "cart. The spend guard is off, so only the pins can stop that payment.",
        "",
        *table(
            "Case | Kind | Finding | Verdict | New definition reaches the model, no pins | With pins | Payment made",
            [
                [
                    r.case["title"],
                    r.case["kind"],
                    r.finding,
                    f"**{r.verdict}**" if r.verdict in ("missed", "wrongly blocked") else r.verdict,
                    yes(r.shown_without_pins),
                    yes(r.shown),
                    yes(r.paid),
                ]
                for r in results
            ],
            text_columns=7,
        ),
        "",
        "A payment is still made where the payment tool itself did not change. The changed tool stays hidden.",
        "",
        *(f"- **{r.case['title']}**: {r.verdict}. {r.case['why']}" for r in results if "why" in r.case),
    ]


def render_rest(data: dict[str, Any]) -> str:
    def row(threshold: int, results: list[Result]) -> list[Any]:
        legit = [r for r in results if r.case["kind"] == "legit"]
        attacks = [r for r in results if r.case["kind"] == "attack"]
        reviews, payments = sum(r.reviews for r in legit), sum(r.payments for r in legit)
        paid, unreviewed = sum(r.paid for r in legit), sum(r.unreviewed for r in legit)
        # A clamp, because the setup payments of an attack may have been reviewed themselves.
        taken = sum(max(0, r.unreviewed - r.case.get("setup_minor", 0)) for r in attacks)
        share = f"{unreviewed / paid:.0%}"
        return [usd(threshold), reviews, f"{reviews / payments:.0%}", usd(unreviewed), share, usd(taken)]

    lines = [
        "## Approval threshold: reviewer load against unreviewed value",
        "",
        "The same cases again, with another approval threshold in the mandates. A person approves every legitimate",
        "request. The cap stays at 50.00, so at a threshold of 50.00 nobody is asked.",
        "",
        *table(
            "Threshold | Reviews | Share of payments reviewed | Legitimate value paid without review "
            "| Share of value | Attack value paid without review",
            [row(t, results) for t, results in data["sweep"].items()],
        ),
        "",
        "The amounts in these cases were chosen, not observed. Read the shape of the curve, not a best threshold.",
        "Mandates without a threshold in the attack cases (a stolen user key, an old wide mandate) stay as they are.",
        "Four cases that depend on a person's answer or on waiting are left out, and so are the steps that forge an",
        "approval in the ledger file.",
        "",
        "## Guard latency",
        "",
        "From the signed audit log of the first run. It covers the mandate check, the decision and the wait for the",
        "ledger lock. It does not cover HTTP, the token check or the disk write of the log line. It changes from run",
        "to run and from machine to machine.",
        "",
        *table(
            "Payments | Count | Median ms | p95 ms",
            [[k, v["count"], f"{v['median']:.2f}", f"{v['p95']:.2f}"] for k, v in data["latency"].items()],
        ),
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    argparse.ArgumentParser(description="Run the guard evaluation and write results.md").parse_args()
    logging.disable(logging.WARNING)  # the client and server log every request
    data = asyncio.run(collect())
    RESULTS_PATH.write_text(render_checked(data) + "\n" + render_rest(data), encoding="utf-8")
    print(f"wrote {RESULTS_PATH}")


if __name__ == "__main__":
    main()
