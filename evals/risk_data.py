"""Synthetic agent payments, some of them fraud, with reports that arrive late.

    uv run python evals/risk_data.py      # writes risk_data.md

Every payment passes the hard limits of its mandate (cap, budget, currency), so the
set holds only what those limits let through. Nothing here is real: no real person,
shop, price or fraud rate. The same seed gives the same payments.

Two views of the truth, and they must not be mixed:

- ``Payment.pattern`` is what happened. Only the final score of a model may read it.
- ``known_fraud(payment, when)`` is what the operator had been told by ``when``. This is
  all that training may read.
"""

from __future__ import annotations

import argparse
import math
import random
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

SUMMARY_PATH = Path(__file__).with_name("risk_data.md")
SEED = 20261225
AGENTS = 1200
DAYS = 150
MINUTE, HOUR, DAY = 60, 3600, 86400
START = 1_767_225_600  # 2026-01-01 00:00 UTC

SHOPS = [f"shop-{n:02d}" for n in range(40)]
CARD_SHOP = "shop-cards"  # sells gift cards, to honest buyers too
SPLIT, GIFT_CARDS, INFLATED, NEW_SHOP, QUIET = "split", "gift cards", "inflated price", "new shop", "quiet"
PATTERNS = {SPLIT: 25, GIFT_CARDS: 20, INFLATED: 20, NEW_SHOP: 20, QUIET: 15}  # weights
SHARE_HIT = 0.25  # agents that are misled once in the whole time
NEVER_REPORTED = 0.10
WRONG_REPORT = 0.001  # good payments that a user reports by mistake


@dataclass(frozen=True)
class Payment:
    agent: str
    at: int
    amount_minor: int
    payee_id: str
    above: int  # the approval threshold in the user's mandate
    pattern: str | None  # the kind of fraud, or None. The truth, which nobody has in time
    reported_at: int | None  # when the user reports it, or None for never


def known_fraud(payment: Payment, when: int) -> bool:
    """What the operator knows at ``when``. False also means "not reported yet"."""
    return payment.reported_at is not None and payment.reported_at <= when


def cap(above: int) -> int:
    return above * 5 // 2


class _Person:
    """One user and their agent: what they buy, where, how often and at what hours."""

    def __init__(self, rng: random.Random, number: int):
        self.rng, self.agent = rng, f"agent-{number:04d}"
        self.usual = rng.lognormvariate(math.log(1200), 0.45)  # a typical purchase, in cents
        self.above = min((1500, 2000, 3000, 5000), key=lambda a: abs(a - self.usual * rng.uniform(1.2, 2.6)))
        self.shops = rng.sample(SHOPS, rng.randint(2, 7))
        self.gap = rng.lognormvariate(math.log(3.5), 0.6) * DAY  # mean time between purchases
        self.hour = rng.gauss(14, 4)
        self.spree = rng.choice((0.0, 0.01, 0.04))  # some people shop in bursts
        self.first = rng.uniform(0, DAYS / 2) * DAY if rng.random() < 0.4 else 0.0  # new users have no history

    def amount(self) -> int:
        while True:
            amount = round(self.rng.lognormvariate(math.log(self.usual), 0.5))
            if 100 <= amount <= cap(self.above):
                return amount

    def shop(self) -> str:
        roll = self.rng.random()
        return CARD_SHOP if roll < 0.01 else self.rng.choice(SHOPS if roll < 0.09 else self.shops)

    def moment(self, day_second: float) -> int:
        day = int(day_second // DAY)
        return START + day * DAY + int((self.rng.gauss(self.hour, 3) % 24) * HOUR)

    def honest(self) -> Iterator[tuple[int, int, str]]:
        when = self.first + self.rng.expovariate(1 / self.gap)
        while when < DAYS * DAY:
            at = self.moment(when)
            yield at, self.amount(), self.shop()
            if self.rng.random() < self.spree:  # presents: several in a row, sometimes the same one
                shop, same = self.shop(), self.amount() if self.rng.random() < 0.5 else None
                for _ in range(self.rng.randint(2, 5)):
                    at += int(self.rng.uniform(2, 40) * MINUTE)
                    yield at, same or self.amount(), shop
            when += self.rng.expovariate(1 / self.gap)
        if self.rng.random() < 0.4:  # a subscription: one shop, one price, every week or month
            amount, shop, step = self.amount(), self.rng.choice(self.shops), self.rng.choice((7, 30)) * DAY
            when = self.first + self.rng.uniform(0, step)
            while when < DAYS * DAY:
                yield START + int(when), amount, shop
                when += step

    def fraud(self) -> tuple[str, list[tuple[int, int, str]]]:
        rng = self.rng
        pattern = rng.choices(list(PATTERNS), weights=PATTERNS.values())[0]
        start = START + int(rng.uniform(self.first / DAY + 1, DAYS) * DAY)
        strange = rng.choice([s for s in SHOPS if s not in self.shops])
        if pattern == SPLIT:  # one large purchase, cut into parts below the threshold
            shop = strange if rng.random() < 0.7 else rng.choice(self.shops)
            parts = [int(self.above * rng.uniform(0.6, 1.0)) for _ in range(rng.randint(3, 6))]
            return pattern, self._row(start, parts, shop, 1, 20)
        if pattern == GIFT_CARDS:
            values = [v for v in (500, 1000, 1500, 1999, 2500, 5000) if v <= self.above]
            return pattern, self._row(start, [rng.choice(values)] * rng.randint(3, 6), CARD_SHOP, 1, 240)
        if pattern == INFLATED:  # a shop the user knows, at a price that is too high
            amount = min(cap(self.above), int(self.amount() * rng.uniform(1.4, 2.5)))
            return pattern, [(self.moment(start - START), amount, rng.choice(self.shops))]
        if pattern == NEW_SHOP:
            return pattern, [(start, int(self.above * rng.uniform(0.7, 1.5)), strange)]
        return pattern, [(self.moment(start - START), self.amount(), self.shop())]  # looks like any other purchase

    def _row(self, start: int, amounts: list[int], shop: str, low: float, high: float) -> list[tuple[int, int, str]]:
        rows = []
        for amount in amounts:
            rows.append((start, amount, shop))
            start += int(self.rng.uniform(low, high) * MINUTE)
        return rows

    def report_after(self, at: int) -> int | None:
        """A user finds out from a statement, days or weeks later, or never."""
        if self.rng.random() < NEVER_REPORTED:
            return None
        return at + int(self.rng.lognormvariate(math.log(9), 0.9) * DAY)


def generate(seed: int = SEED, agents: int = AGENTS) -> list[Payment]:
    rng = random.Random(seed)
    out: list[Payment] = []
    for number in range(agents):
        # Each person has their own stream, so a change for one does not move all others.
        person = _Person(random.Random(rng.getrandbits(64)), number)
        for at, amount, shop in person.honest():
            reported = person.report_after(at) if person.rng.random() < WRONG_REPORT else None
            out.append(Payment(person.agent, at, amount, shop, person.above, None, reported))
        if person.rng.random() < SHARE_HIT:
            pattern, rows = person.fraud()
            first_report = person.report_after(rows[-1][0])  # one report covers the whole incident
            out += [Payment(person.agent, at, amt, s, person.above, pattern, first_report) for at, amt, s in rows]
    end = START + DAYS * DAY
    return sorted((p for p in out if p.at < end), key=lambda p: (p.at, p.agent))


def render(payments: list[Payment]) -> str:
    fraud = [p for p in payments if p.pattern]
    delays = sorted((p.reported_at - p.at) / DAY for p in fraud if p.reported_at)
    known = [sum(known_fraud(p, p.at + d * DAY) for p in fraud) / len(fraud) for d in (1, 7, 14, 30, 60)]
    kinds = Counter(p.pattern for p in fraud)
    incidents = Counter(pattern for pattern, _ in {(p.pattern, p.agent) for p in fraud})
    value = sum(p.amount_minor for p in payments)
    lost = sum(p.amount_minor for p in fraud)
    never = sum(p.reported_at is None for p in fraud) / len(fraud)
    wrong = sum(p.pattern is None and p.reported_at is not None for p in payments)
    what = {
        SPLIT: "one purchase cut into 3 to 6 parts, each at or below the approval threshold",
        GIFT_CARDS: "3 to 6 gift cards of one value",
        INFLATED: "a known shop, at 1.4 to 2.5 times a usual price",
        NEW_SHOP: "one larger payment to a shop the user never used",
        QUIET: "drawn from the same distribution as the user's own purchases",
    }
    return "\n".join(
        [
            "# Synthetic agent payments",
            "",
            "Written by `evals/risk_data.py`. Do not edit it by hand. Amounts are sandbox US dollars.",
            "",
            "**All of it is invented**, by the author who also writes the detector. The share of fraud, the patterns",
            "and the delays are choices, not observations. A result on this data shows how a method behaves here. It",
            "says nothing about fraud in real payments.",
            "",
            f"{len(payments):,} payments by {len({p.agent for p in payments}):,} agents in {DAYS} days, seed `{SEED}`.",
            f"{len(fraud):,} are fraud ({len(fraud) / len(payments):.2%} of payments, {lost / value:.2%} of value).",
            "Every payment is inside the cap and the budget of its mandate, so no hard limit stops any of them.",
            "",
            "| Pattern | Incidents | Payments | What it looks like |",
            "| --- | ---: | ---: | --- |",
            *(f"| {k} | {incidents[k]} | {kinds[k]} | {what[k]} |" for k in PATTERNS),
            "",
            "Good payments overlap with these on purpose: some users buy presents in bursts, try new shops, pay the",
            "same subscription price every week, or buy gift cards. The `quiet` pattern cannot be told apart at all.",
            "",
            "## Reports arrive late",
            "",
            "The operator learns about fraud only when the user reports it. One report covers one incident.",
            "",
            "| Days after the payment | Fraud payments reported by then |",
            "| ---: | ---: |",
            *(f"| {d} | {share:.0%} |" for d, share in zip((1, 7, 14, 30, 60), known, strict=True)),
            "",
            f"The median delay is {delays[len(delays) // 2]:.0f} days. {never:.0%} of the fraud is never reported.",
            f"{wrong} good payments are reported by mistake. A model trained on last week would learn that",
            "last week's fraud was good.",
            "",
        ]
    )


def main() -> None:
    argparse.ArgumentParser(description="Generate the payments and write risk_data.md").parse_args()
    SUMMARY_PATH.write_text(render(generate()), encoding="utf-8")
    print(f"wrote {SUMMARY_PATH}")


if __name__ == "__main__":
    main()
