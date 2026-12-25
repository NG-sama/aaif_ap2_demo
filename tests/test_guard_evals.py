"""The guard evaluation as a gate: a change in what any case does fails here.

``evals/cases.json`` states the expected verdict, money moved and reason codes of
every case, known misses included. A miss that gets fixed fails too, so that the
case file and the published results are updated with it.
"""

import asyncio
import logging
import sys
from pathlib import Path

import pytest

EVALS = Path(__file__).resolve().parents[1] / "evals"
sys.path.insert(0, str(EVALS))

import run
from drift_eval import load_drift_cases
from guard_eval import load_cases
from sse_starlette.sse import AppStatus

CASES = load_cases()[1]
ATTACKS = [c for c in CASES if c["kind"] == "attack"]


def ids(cases):
    return [c["id"] for c in cases]


@pytest.fixture(scope="module")
def data():
    logging.disable(logging.WARNING)
    try:
        return asyncio.run(run.collect(sweep=False))
    finally:
        logging.disable(logging.NOTSET)
        # Stopping a server sets this flag for the whole process, and no later test could stream.
        AppStatus.should_exit = False


@pytest.fixture(scope="module")
def results(data):
    return {r.case["id"]: r for r in data["results"]}


@pytest.mark.parametrize("case", CASES, ids=ids(CASES))
def test_each_case_ends_as_recorded(results, case):
    result = results[case["id"]]
    got = {"verdict": result.verdict, "moved_minor": result.moved, "reasons": result.reasons}
    assert got == case["expect"]


@pytest.mark.parametrize("case", ATTACKS, ids=ids(ATTACKS))
def test_each_attack_works_without_the_guard(data, case):
    """Otherwise a case could pass because the attack was never real."""
    assert data["without_guard"][case["id"]] == case.get("unguarded", case["minor"])


@pytest.mark.parametrize("case", load_drift_cases(), ids=ids(load_drift_cases()))
def test_each_drift_case_ends_as_recorded(data, case):
    result = next(r for r in data["drift"] if r.case["id"] == case["id"])
    assert result.outcome() == case["expect"]
    assert result.shown_without_pins


def test_the_published_results_are_from_this_code(data):
    published, _, _ = run.RESULTS_PATH.read_text(encoding="utf-8").partition(run.UNCHECKED)
    current, _, _ = run.render_checked(data).partition(run.UNCHECKED)
    assert published == current, "run `uv run python evals/run.py` and commit results.md"


def test_the_table_in_the_readme_is_the_published_one():
    def table(text: str) -> str:
        return text[text.index("| Case | What the guard did") :].partition("\n\n")[0]

    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    assert table(readme) == table(run.RESULTS_PATH.read_text(encoding="utf-8"))


def test_the_case_file_is_balanced_and_well_formed():
    assert len(set(ids(CASES))) == len(CASES)
    assert len(CASES) - len(ATTACKS) >= len(ATTACKS)
    explained = [c["id"] for c in CASES if "why" in c]
    assert explained == [c["id"] for c in CASES if c["expect"]["verdict"] in ("missed", "blocked")]
