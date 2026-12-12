"""The labelled benchmark corpus (benchmarks/corpus) as a regression gate.

Precision and recall must not fall below the floors measured when the corpus was added, per
split and per profile. Floors sit a little under the measured values, so one sample flipping is
a failure only when it matters. Raise them when a real improvement lands; never lower them to
make a change pass. The scan is in process; benchmarks/evaluate.py gives the same numbers.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from _analyze import analyze

CORPUS = Path(__file__).resolve().parent.parent / "benchmarks" / "corpus"
ROWS = [
    json.loads(line) for line in (CORPUS / "labels.jsonl").read_text("utf-8").splitlines() if line
]
MEDIUM = {"medium", "high", "critical"}

# (profile, split) -> (min precision, min recall)
FLOORS = {
    ("default", "dev"): (0.95, 0.55),
    ("default", "test"): (0.95, 0.45),
    ("strict", "dev"): (0.95, 0.80),
    ("strict", "test"): (0.95, 0.50),
}


def flagged(row: dict, strict: bool) -> bool:
    sample = (CORPUS / row["path"]).parent
    while sample.parent != CORPUS / "samples":
        sample = sample.parent
    files = {
        str(p.relative_to(sample)): p.read_text("utf-8") for p in sample.rglob("*") if p.is_file()
    }
    return any(f["severity"] in MEDIUM for f in analyze(files, strict=strict)["findings"])


@pytest.fixture(scope="module")
def results() -> dict[bool, list[tuple[dict, bool]]]:
    return {strict: [(r, flagged(r, strict)) for r in ROWS] for strict in (False, True)}


def test_the_manifest_is_complete_and_balanced() -> None:
    assert len(ROWS) >= 150
    assert len({r["path"] for r in ROWS}) == len(ROWS)
    assert all((CORPUS / r["path"]).is_file() for r in ROWS)
    positives = sum(r["label"] for r in ROWS)
    assert 0.4 <= positives / len(ROWS) <= 0.6
    assert {r["split"] for r in ROWS} == {"dev", "test"}
    assert {r["difficulty"] for r in ROWS} == {"easy", "hard"}


@pytest.mark.parametrize(("profile", "split"), list(FLOORS))
def test_precision_and_recall_stay_above_their_floors(results, profile: str, split: str) -> None:
    rows = [(r, f) for r, f in results[profile == "strict"] if r["split"] == split]
    tp = sum(r["label"] == 1 and f for r, f in rows)
    fp = sum(r["label"] == 0 and f for r, f in rows)
    fn = sum(r["label"] == 1 and not f for r, f in rows)
    precision, recall = tp / (tp + fp), tp / (tp + fn)
    min_p, min_r = FLOORS[(profile, split)]
    assert precision >= min_p, f"precision {precision:.3f} < {min_p} ({fp} false positives)"
    assert recall >= min_r, f"recall {recall:.3f} < {min_r} ({fn} missed)"
