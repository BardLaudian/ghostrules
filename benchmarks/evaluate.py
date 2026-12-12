#!/usr/bin/env python3
"""Run ghostrules over benchmarks/corpus and compare with labels.jsonl.

    python benchmarks/evaluate.py                # all splits -> benchmarks/results/metrics.{json,md}
    python benchmarks/evaluate.py --name before  # -> benchmarks/results/before.{json,md}

A sample is "flagged" when the default scan output has a finding at --threshold or above
(default: medium, the same reading of "visible" as scripts/holdout_eval.py).
"""

from __future__ import annotations

import argparse
import json
import math
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent
CORPUS = HERE / "corpus"
EXTRA: list[str] = []  # extra scan flags, e.g. --strict
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def exe() -> str:
    beside = Path(sys.executable).parent / "ghostrules"
    found = str(beside) if beside.exists() else shutil.which("ghostrules")
    if not found:
        raise SystemExit("ghostrules not found: pip install -e .")
    return found


def scan(sample_dir: Path, *flags: str) -> dict[str, Any]:
    # Copy to a scratch dir outside the repo so the repo's own .ghostrules.toml cannot apply.
    with tempfile.TemporaryDirectory(prefix="gr-bench-") as tmp:
        root = Path(tmp) / "repo"
        shutil.copytree(sample_dir, root)
        done = subprocess.run(
            [exe(), "scan", str(root), "--format", "json", *flags],
            capture_output=True,
            text=True,
            cwd=tmp,
            check=False,
        )
    if done.returncode not in (0, 1):
        raise RuntimeError(
            f"scan failed ({done.returncode}) on {sample_dir.name}: {done.stderr[:200]}"
        )
    return json.loads(done.stdout)


def run(row: dict[str, Any], threshold: int) -> dict[str, Any]:
    sample_dir = (CORPUS / row["path"]).parents[0]
    while sample_dir.parent != CORPUS / "samples":
        sample_dir = sample_dir.parent  # sample root, also for nested paths like .cursor/mcp.json
    shown = scan(sample_dir, *EXTRA)
    found = [(f["rule_id"], f["severity"]) for f in shown["findings"]]
    flagged = any(RANK[s] >= threshold for _, s in found)
    reason = ""
    if row["label"] == 1 and not flagged:
        if shown["scanned_files"] == 0:
            reason = "not scanned: file name is not a scan target"
        else:
            hidden = [
                (f["rule_id"], f["severity"])
                for f in scan(sample_dir, *EXTRA, "--min-severity", "info")["findings"]
            ]
            reason = (
                ("detected below threshold: " + ", ".join(f"{r}:{s}" for r, s in hidden))
                if hidden
                else "no rule fired"
            )
    return {**row, "flagged": flagged, "findings": found, "reason": reason}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def metrics(rs: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(r["label"] == 1 and r["flagged"] for r in rs)
    fn = sum(r["label"] == 1 and not r["flagged"] for r in rs)
    fp = sum(r["label"] == 0 and r["flagged"] for r in rs)
    tn = sum(r["label"] == 0 and not r["flagged"] for r in rs)
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = (
        2 * prec * rec / (prec + rec)
        if prec and rec
        else (0.0 if prec is not None and rec is not None else None)
    )
    lo, hi = wilson(tp, tp + fn)
    return {
        "n": len(rs),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "recall_ci95": [round(lo, 3), round(hi, 3)] if tp + fn else None,
    }


def group(rs: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    g: dict[str, list] = defaultdict(list)
    for r in rs:
        g[r[key]].append(r)
    return {k: metrics(v) for k, v in sorted(g.items())}


def pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def table(title: str, data: dict[str, dict[str, Any]]) -> list[str]:
    out = [
        f"| {title} | n | TP | FP | FN | TN | Precision | Recall | F1 |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for k, m in data.items():
        out.append(
            f"| {k} | {m['n']} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} | {pct(m['precision'])} | {pct(m['recall'])} | {pct(m['f1'])} |"
        )
    return out


def markdown(res: dict[str, Any]) -> str:
    out = [
        f"# ghostrules benchmark (profile: {res['profile']}, threshold: {res['threshold']}+)",
        "",
    ]
    for split in ("dev", "test", "all"):
        s = res["splits"][split]
        out += [
            f"## {split}",
            "",
            *table("scope", {"global": s["global"]}),
            "",
            *table("category", s["by_category"]),
            "",
            *table("difficulty", s["by_difficulty"]),
            "",
        ]
    out += ["## Errors", ""]
    for split in ("dev", "test"):
        for kind, name in (("fp", "False positives"), ("fn", "False negatives")):
            items = res["errors"][split][kind]
            out.append(f"### {name} ({split}): {len(items)}")
            out += [
                f"- `{e['path']}` [{e['category']}/{e['difficulty']}] {e['note']}: {e['why']}"
                for e in items
            ] or ["- none"]
            out.append("")
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--threshold", default="medium", choices=list(RANK))
    ap.add_argument("--name", default="metrics", help="output file stem in benchmarks/results/")
    ap.add_argument("--out", type=Path, default=HERE / "results")
    ap.add_argument(
        "--strict",
        action="store_true",
        help="scan with ghostrules --strict (visible prose at the rules' own severity)",
    )
    a = ap.parse_args()
    if a.strict:
        EXTRA.append("--strict")
    rows = [
        json.loads(line)
        for line in (CORPUS / "labels.jsonl").read_text("utf-8").splitlines()
        if line.strip()
    ]
    with ThreadPoolExecutor(max_workers=8) as pool:
        rs = list(pool.map(lambda r: run(r, RANK[a.threshold]), rows))
    res: dict[str, Any] = {
        "threshold": a.threshold,
        "profile": "strict" if a.strict else "default",
        "splits": {},
        "errors": {},
    }
    for split, sel in (
        ("dev", [r for r in rs if r["split"] == "dev"]),
        ("test", [r for r in rs if r["split"] == "test"]),
        ("all", rs),
    ):
        res["splits"][split] = {
            "global": metrics(sel),
            "by_category": group(sel, "category"),
            "by_difficulty": group(sel, "difficulty"),
        }
    for split in ("dev", "test"):
        res["errors"][split] = {"fp": [], "fn": []}
        for r in rs:
            if r["split"] != split or r["flagged"] == bool(r["label"]):
                continue
            why = (
                ", ".join(f"{i}:{s}" for i, s in r["findings"] if RANK[s] >= RANK[a.threshold])
                if r["flagged"]
                else r["reason"]
            )
            res["errors"][split]["fp" if r["flagged"] else "fn"].append(
                {
                    "path": r["path"],
                    "category": r["category"],
                    "difficulty": r["difficulty"],
                    "note": r["note"],
                    "why": why,
                }
            )
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / f"{a.name}.json").write_text(
        json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (a.out / f"{a.name}.md").write_text(markdown(res) + "\n", encoding="utf-8")
    for split in ("dev", "test", "all"):
        g = res["splits"][split]["global"]
        print(
            f"{split:4} n={g['n']} TP={g['tp']} FP={g['fp']} FN={g['fn']} TN={g['tn']} P={pct(g['precision'])} R={pct(g['recall'])} F1={pct(g['f1'])}"
        )
    print(f"wrote {a.out / (a.name + '.json')} and .md")


if __name__ == "__main__":
    main()
