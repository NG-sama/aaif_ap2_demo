"""Train the risk score on late labels, and compare it with the rules at the same cost.

    uv run python evals/risk_eval.py --train     # writes risk_model.json, then prints the report

``run.py`` puts the same report into results.md. The time line, fixed before the first run:

    day 0 to 50      train. Labels are the reports that arrived by day 100
    day 50 to 70     choose the cut-off for each allowed share of good purchases held
    day 70 to 100    left out: too much fraud is not reported yet
    day 100 to 150   test, once, with the truth

Every method sees the same payments, and all of them go through. In shadow mode a flag
changes nothing, so no method gets credit for what a stopped payment would have prevented.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict, deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

import risk_data
from risk_data import DAY, PATTERNS, START, Payment, known_fraud

from aaif_ap2_demo.guard import risk

TRAIN, CHOOSE, TODAY, END = (START + d * DAY for d in (50, 70, 100, 150))
BUDGETS = (0.01, 0.02, 0.05)  # share of good purchases that may be held
FRESH_SEEDS = range(1, 11)
MODEL_ID = "logreg-synthetic-1"

AMOUNT, PERIOD, SCORE, BOTH = "Rule: one payment", "Rule: 24 hours", "Score alone", "24-hour rule + score"


@dataclass(frozen=True)
class Row:
    payment: Payment
    values: list[float]


def replay(payments: Sequence[Payment]) -> list[Row]:
    """The features of each payment, from what the ledger holds just before it."""
    past: dict[str, deque[risk.Past]] = defaultdict(lambda: deque(maxlen=risk.MAX_HISTORY))
    rows = []
    for p in payments:
        history = past[p.agent]
        while history and history[0].at <= p.at - risk.HISTORY_SECONDS:
            history.popleft()
        values = risk.features(history, now=p.at, amount_minor=p.amount_minor, payee_id=p.payee_id, limit=p.above)
        rows.append(Row(p, values))
        history.append(risk.Past(p.at, p.amount_minor, p.payee_id))
    return rows


def train(rows: Sequence[Row], *, until: int = TRAIN, known_at: int = TODAY) -> risk.Model:
    from sklearn.linear_model import LogisticRegression  # only training needs it
    from sklearn.preprocessing import StandardScaler

    chosen = [r for r in rows if r.payment.at < until]
    scaler = StandardScaler().fit([r.values for r in chosen])
    fit = LogisticRegression(max_iter=1000).fit(
        scaler.transform([r.values for r in chosen]), [known_fraud(r.payment, known_at) for r in chosen]
    )
    vectors = {"mean": scaler.mean_, "scale": scaler.scale_, "weights": fit.coef_[0]}
    return risk.Model(
        MODEL_ID,
        **{name: tuple(round(float(v), 6) for v in vector) for name, vector in vectors.items()},
        bias=round(float(fit.intercept_[0]), 6),
    )


# --------------------------------------------------------------------------- #
# Methods: each returns one flag per row
# --------------------------------------------------------------------------- #
def rule(rows: Sequence[Row], strictness: float, period: int | None) -> list[bool]:
    """The approval threshold of the policy, times ``strictness``. 1.0 is what the user signed."""
    unseen: dict[str, deque[tuple[int, int]]] = defaultdict(deque)
    flags = []
    for p in (r.payment for r in rows):
        paid = unseen[p.agent]
        while paid and (period is None or paid[0][0] <= p.at - period):
            paid.popleft()
        held = sum(amount for _, amount in paid) + p.amount_minor > p.above * strictness
        if not held:  # a person looks at a held payment, so it does not use up the threshold
            paid.append((p.at, p.amount_minor))
        flags.append(held)
    return flags


def held_share(rows: Sequence[Row], flags: Sequence[bool], good: Callable[[Payment], bool]) -> float:
    chosen = [f for r, f in zip(rows, flags, strict=True) if good(r.payment)]
    return sum(chosen) / len(chosen)


@dataclass(frozen=True)
class Cuts:
    """What was chosen on days 50 to 70 for one allowed share of good purchases held."""

    amount: float
    period: float
    score: int
    half_period: float
    half_score: int
    extra_score: dict[int | None, int]  # on top of the rule as signed, by its period


def choose(rows: Sequence[Row], model: risk.Model, budget: float) -> Cuts:
    def good(p: Payment) -> bool:  # the operator's view: nobody has reported it
        return not known_fraud(p, TODAY)

    def loosest_rule(period: int | None, share: float) -> float:
        steps = [n / 20 for n in range(10, 201)]
        return next(s for s in steps if held_share(rows, rule(rows, s, period), good) <= share)

    scores = [model.score(r.values) for r in rows]

    def lowest_score(before: Sequence[bool], extra: bool = False) -> int:
        """``extra``: the budget comes on top of what ``before`` holds already."""
        free = budget * sum(good(r.payment) for r in rows)
        if not extra:
            free -= sum(f for r, f in zip(rows, before, strict=True) if good(r.payment))
        left = sorted((s for r, s, f in zip(rows, scores, before, strict=True) if good(r.payment) and not f))
        return left[-int(free) - 1]  # flag what is above this one

    half = loosest_rule(DAY, budget / 2)  # the rule gets one half of the budget, the score the rest
    return Cuts(
        amount=loosest_rule(None, budget),
        period=loosest_rule(DAY, budget),
        score=lowest_score([False] * len(rows)),
        half_period=half,
        half_score=lowest_score(rule(rows, half, DAY)),
        extra_score={period: lowest_score(rule(rows, 1.0, period), extra=True) for period in (None, DAY)},
    )


def flags_for(rows: Sequence[Row], model: risk.Model, cuts: Cuts) -> dict[str, list[bool]]:
    scores = [model.score(r.values) for r in rows]
    half = rule(rows, cuts.half_period, DAY)
    return {
        AMOUNT: rule(rows, cuts.amount, None),
        PERIOD: rule(rows, cuts.period, DAY),
        SCORE: [s > cuts.score for s in scores],
        BOTH: [f or s > cuts.half_score for f, s in zip(half, scores, strict=True)],
    }


def measure(rows: Sequence[Row], flags: Sequence[bool]) -> dict[str, Any]:
    """Against the truth. Only the test may call this."""
    fraud = [(r.payment, f) for r, f in zip(rows, flags, strict=True) if r.payment.pattern]
    incidents: dict[str, bool] = defaultdict(bool)
    for p, f in fraud:
        incidents[p.agent] |= f
    return {
        "good_held": held_share(rows, flags, lambda p: p.pattern is None),
        "payments": sum(f for _, f in fraud) / len(fraud),
        "value": sum(p.amount_minor for p, f in fraud if f) / sum(p.amount_minor for p, _ in fraud),
        "incidents": sum(incidents.values()) / len(incidents),
        "patterns": {k: _share([f for p, f in fraud if p.pattern == k]) for k in PATTERNS},
        "fraud": len(fraud),
        "good": len(rows) - len(fraud),
        "incident_count": len(incidents),
    }


def _share(flags: Sequence[bool]) -> float:
    return sum(flags) / len(flags)


def between(rows: Sequence[Row], start: int, end: int) -> list[Row]:
    return [r for r in rows if start <= r.payment.at < end]


def collect(model: risk.Model | None = None, rows: Sequence[Row] | None = None, fresh: bool = True) -> dict[str, Any]:
    model = model or risk.load_model()
    rows = rows or replay(risk_data.generate())
    test = between(rows, TODAY, END)
    cuts = {b: choose(between(rows, TRAIN, CHOOSE), model, b) for b in BUDGETS}
    signed = {}
    for name, period in ((AMOUNT, None), (PERIOD, DAY)):
        alone, cut = rule(test, 1.0, period), cuts[BUDGETS[0]].extra_score[period]
        both = [f or model.score(r.values) > cut for r, f in zip(test, alone, strict=True)]
        signed |= {name: measure(test, alone), f"{name} + score": measure(test, both)}
    data: dict[str, Any] = {
        "signed": signed,
        "equal": {b: {k: measure(test, f) for k, f in flags_for(test, model, c).items()} for b, c in cuts.items()},
    }
    if fresh:
        worlds = [between(replay(risk_data.generate(seed)), TODAY, END) for seed in FRESH_SEEDS]
        results = [{k: measure(w, f) for k, f in flags_for(w, model, cuts[BUDGETS[0]]).items()} for w in worlds]
        data["fresh"] = {k: [r[k] for r in results] for k in (AMOUNT, PERIOD, SCORE, BOTH)}
    return data


def render(data: dict[str, Any], table: Callable[..., list[str]]) -> list[str]:
    def cells(m: dict[str, Any]) -> list[str]:
        return [f"{m['good_held']:.1%}", *(f"{m[k]:.0%}" for k in ("payments", "value", "incidents"))]

    def spread(runs: list[dict[str, Any]], key: str, digits: int = 0) -> str:
        values = sorted(r[key] for r in runs)
        return f"{sum(values) / len(values):.{digits}%} ({values[0]:.{digits}%} to {values[-1]:.{digits}%})"

    one = data["signed"][AMOUNT]
    columns = "Good purchases held | Fraud payments caught | Fraud value caught | Incidents caught"
    return [
        "## Risk score in shadow mode, against the rules",
        "",
        "A different set: synthetic payments that every hard limit lets through ([`risk_data.md`](./risk_data.md)).",
        "The same author wrote the data, the rules and the score, so this compares methods on invented fraud. It",
        "does not predict results on real payments. The score is logged only. It holds nothing in the server.",
        "",
        f"The test is days 100 to 150: {one['good']:,} good and {one['fraud']} fraud payments, {one['incident_count']} incidents.",
        "The model learned from days 0 to 50, with the reports that had arrived by day 100. Cut-offs come from days 50 to 70.",
        "",
        "### At the threshold that the user signed",
        "",
        f"The score may hold {BUDGETS[0]:.0%} more of the good purchases than the rule does alone.",
        "",
        *table(f"Method | {columns}", [[k, *cells(m)] for k, m in data["signed"].items()]),
        "",
        "### At the same cost to honest users",
        "",
        "Each method is made stricter or looser until it holds the same share of good purchases on days 50 to 70.",
        "The share it then holds in the test differs a little. The last method spends half on the rule, half on the score.",
        "",
        *table(
            f"Aim | Method | {columns}",
            [[f"{b:.0%}", k, *cells(m)] for b, methods in data["equal"].items() for k, m in methods.items()],
            text_columns=2,
        ),
        "",
        f"### By kind of fraud, with {BUDGETS[0]:.0%} of good purchases held",
        "",
        *table(
            f"Method | {' | '.join(PATTERNS)}",
            [[k, *(f"{s:.0%}" for s in m["patterns"].values())] for k, m in data["equal"][BUDGETS[0]].items()],
        ),
        "",
        "Share of fraud payments caught. A quiet purchase looks like any other, so a catch there is luck.",
        "",
        "### The same model and cut-offs on 10 other worlds",
        "",
        "New agents and new fraud from other seeds, days 100 to 150. Mean, then lowest and highest.",
        "",
        *table(
            "Method | Good purchases held | Fraud value caught | Incidents caught",
            [
                [k, spread(runs, "good_held", 1), spread(runs, "value"), spread(runs, "incidents")]
                for k, runs in data["fresh"].items()
            ],
        ),
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare the risk score with the rules")
    parser.add_argument("--train", action="store_true", help="train again and write the model file")
    args = parser.parse_args()
    from run import table

    rows = replay(risk_data.generate())
    if args.train:
        model = train(rows)
        content = {
            "model_id": model.model_id,
            "trained_on": "synthetic payments, evals/risk_data.py",
            "features": risk.FEATURES,
            "mean": model.mean,
            "scale": model.scale,
            "weights": model.weights,
            "bias": model.bias,
        }
        risk.MODEL_PATH.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
        naive = train(rows, until=TODAY)  # recent fraud that nobody reported yet counts as good
        caught = collect(naive, rows, fresh=False)["equal"][BUDGETS[0]][SCORE]
        print(f"trained on days 0 to 100 instead: {caught}\n")
    print("\n".join(render(collect(rows=rows), table)))


if __name__ == "__main__":
    main()
