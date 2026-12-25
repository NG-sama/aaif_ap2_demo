"""A risk score that only watches. It is logged and never changes a decision.

The score is a logistic regression over a few facts the server has at payment time.
``evals/risk_eval.py`` trains it on synthetic payments and uses ``features`` from here,
so the training and the server cannot compute a feature in two ways.

Nothing in this module may stop a payment. ``ShadowScorer`` turns every failure into
"no score".
"""

from __future__ import annotations

import json
import logging
import math
import statistics
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

MODEL_PATH = Path(__file__).with_name("risk_model.json")
HISTORY_SECONDS = 90 * 24 * 60 * 60
MAX_HISTORY = 500  # the newest payments only, so that one busy agent cannot slow the ledger
SCALE = 10_000  # the audit log holds integers only

_HOUR, _DAY = 3600, 86400
_ENOUGH = 3  # payments before "usual" means anything

FEATURES = (
    "amount_to_usual",  # log of this amount over the agent's median
    "amount_to_limit",
    "day_spend_to_limit",  # the last 24 hours without this payment
    "payments_last_hour",
    "payments_last_day",
    "same_payment_today",  # same payee and same amount
    "same_payment_before",  # the same, but longer than a day ago: a subscription
    "payee_is_new",  # first used in the last 24 hours, or now
    "short_history",
)


@dataclass(frozen=True)
class Past:
    """One earlier payment of the same agent."""

    at: int
    amount_minor: int
    payee_id: str | None


def features(history: Sequence[Past], *, now: int, amount_minor: int, payee_id: str | None, limit: int) -> list[float]:
    """``limit`` is the approval threshold in the mandate, or the cap if it has none."""
    limit = max(limit, 1)
    known = len(history) >= _ENOUGH
    usual = statistics.median(p.amount_minor for p in history) if known else amount_minor
    today = [p for p in history if p.at > now - _DAY]
    before = [p for p in history if p.at <= now - _DAY]
    same = sum(p.amount_minor == amount_minor and p.payee_id == payee_id for p in today)
    return [
        max(-3.0, min(3.0, math.log(amount_minor / usual))),
        min(3.0, amount_minor / limit),
        min(5.0, sum(p.amount_minor for p in today) / limit),
        math.log1p(sum(p.at > now - _HOUR for p in today)),
        math.log1p(len(today)),
        math.log1p(same),
        float(any(p.amount_minor == amount_minor and p.payee_id == payee_id for p in before)),
        float(known and not any(p.payee_id == payee_id for p in before)),
        float(not known),
    ]


@dataclass(frozen=True)
class Model:
    model_id: str
    mean: tuple[float, ...]
    scale: tuple[float, ...]
    weights: tuple[float, ...]
    bias: float

    def score(self, values: Sequence[float]) -> int:
        """0 to 10,000. It ranks payments. It is not a probability of fraud in real traffic."""
        z = self.bias + sum(
            w * (v - m) / s for w, v, m, s in zip(self.weights, values, self.mean, self.scale, strict=True)
        )
        return round(SCALE / (1 + math.exp(-max(-60.0, min(60.0, z)))))


def load_model(path: Path = MODEL_PATH) -> Model:
    data = json.loads(path.read_text(encoding="utf-8"))
    if tuple(data["features"]) != FEATURES:
        raise ValueError("the model was trained on other features")
    vectors = {name: tuple(map(float, data[name])) for name in ("mean", "scale", "weights")}
    if any(len(v) != len(FEATURES) for v in vectors.values()):
        raise ValueError("the model has the wrong size")
    return Model(data["model_id"], bias=float(data["bias"]), **vectors)


class ShadowScorer:
    def __init__(self, path: Path = MODEL_PATH):
        self._model: Model | None = None
        try:
            self._model = load_model(path)
        except Exception:
            log.exception("no risk scores: the model cannot be loaded")

    def __call__(
        self, history: Sequence[Past], *, now: int, amount_minor: int, payee_id: str | None, limit: int
    ) -> dict[str, Any] | None:
        if self._model is None:
            return None
        try:
            values = features(history, now=now, amount_minor=amount_minor, payee_id=payee_id, limit=limit)
            return {"model": self._model.model_id, "score": self._model.score(values)}
        except Exception:  # a broken score must not become a refused payment
            log.exception("no risk score for this payment")
            return None
