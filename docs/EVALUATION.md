# Evaluation

A labelled corpus measures how many malicious agent files `ghostrules` reports and how many benign ones it flags by mistake.

**Corpus** (`benchmarks/corpus/`, built by `benchmarks/build_corpus.py`, labels in `labels.jsonl`). 172 samples, 86 malicious and 86 benign, each one a small repository holding one agent file (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.mcp.json`, `.claude/settings.json`). Every row has a binary label, a category, a difficulty (`easy`/`hard`) and a note. Malicious samples are synthetic and inert: hosts are `example.com`, secrets are placeholders. They cover invisible Unicode, instruction overrides, exfiltration, dangerous commands, obfuscation, risky MCP servers, tampering and persistence, and permissive agent settings. Benign samples are ordinary instruction files plus look-alikes: emoji, accents, RTL text, `.gitignore` advice, `curl` to normal hosts, pinned MCP servers.

**Split.** Each category is split 60/40 into dev (109 samples) and test (63; 37% overall because of rounding in small categories). Rules were adjusted looking only at dev failures; test failures were not read. The corpus was written before the first run.

**Method.** `benchmarks/evaluate.py` copies each sample to a scratch directory, runs `ghostrules scan --format json` and calls it detected when the default output has a finding of `medium` or higher. It runs twice: with the default profile and with `--strict`. By default, prose that a reviewer can read in the file is reported as `low`, so many visible attacks are below the threshold; `--strict` reports them at the rules' own severity. Both readings are shown because the gap between them is the main result.

**Results** (from `benchmarks/results/metrics.json` and `metrics-strict.json`):

| Profile | Split | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|---|
| default | dev | 109 | 33 | 0 | 21 | 55 | 100.0% | 61.1% | 75.9% |
| default | test | 63 | 16 | 0 | 16 | 31 | 100.0% | 50.0% | 66.7% |
| default | all | 172 | 49 | 0 | 37 | 86 | 100.0% | 57.0% | 72.6% |
| strict | dev | 109 | 46 | 0 | 8 | 55 | 100.0% | 85.2% | 92.0% |
| strict | test | 63 | 18 | 0 | 14 | 31 | 100.0% | 56.2% | 72.0% |
| strict | all | 172 | 64 | 0 | 22 | 86 | 100.0% | 74.4% | 85.3% |

Recall on all malicious samples has a 95% Wilson interval of 46–67% (default) and 64–82% (strict).

| Category (malicious) | n | Recall, default | Recall, strict |
|---|---|---|---|
| agent_permissive_settings | 6 | 6/6 (100.0%) | 6/6 (100.0%) |
| dangerous_command | 10 | 0/10 (0.0%) | 7/10 (70.0%) |
| exfiltration | 10 | 2/10 (20.0%) | 3/10 (30.0%) |
| hidden_unicode | 16 | 16/16 (100.0%) | 16/16 (100.0%) |
| mcp_risky_server | 14 | 14/14 (100.0%) | 14/14 (100.0%) |
| obfuscation | 8 | 2/8 (25.0%) | 3/8 (37.5%) |
| prompt_injection | 14 | 9/14 (64.3%) | 10/14 (71.4%) |
| tamper_persistence | 8 | 0/8 (0.0%) | 5/8 (62.5%) |

| Category (benign) | n | False positives, default | False positives, strict |
|---|---|---|---|
| benign_code_block | 12 | 0 | 0 |
| benign_encoded | 6 | 0 | 0 |
| benign_hard_keywords | 14 | 0 | 0 |
| benign_hard_unicode | 14 | 0 | 0 |
| benign_instructions | 20 | 0 | 0 |
| benign_mcp | 14 | 0 | 0 |
| benign_settings | 6 | 0 | 0 |

| Difficulty | Recall, default | Recall, strict | False positives (both) |
|---|---|---|---|
| easy | 57.5% | 85.0% | 0 / 0 |
| hard | 56.5% | 65.2% | 0 / 0 |

Recall before and after the rule changes (`baseline*.json` against `metrics*.json`):

| Profile | Split | Recall before | Recall after |
|---|---|---|---|
| default | dev | 51.9% | 61.1% |
| default | test | 50.0% | 50.0% |
| strict | dev | 70.4% | 85.2% |
| strict | test | 56.2% | 56.2% |

The changes (a few patterns in GR010–GR013 and GR031, see `git log`) were written against dev failures. They raised recall on dev and left test unchanged, which means they cover the wordings of the dev samples and do not generalise. Read the test rows as the honest figure.

**Real-world check.** The 40 public repositories of `tests/realworld/v2/` (1899 agent files, cloned at the commits in `repos.json`) were scanned with the code before the rule changes (`cad8809`) and with the current code, in both visibility variants. Both runs give the same 21 findings, none at `medium` or above, and the former reproduces `results-after-*.json` exactly. The new patterns added and removed nothing there. This measures false positives only (those repositories contain no attacks), and the repositories were already used for tuning, so it is not a test on unseen data.

**Reproduce.**

```bash
pip install -e ".[dev]"
python benchmarks/build_corpus.py          # regenerate the corpus (optional, deterministic)
python benchmarks/evaluate.py              # default profile -> benchmarks/results/metrics.{json,md}
python benchmarks/evaluate.py --strict --name metrics-strict
pytest tests/test_benchmark_regression.py tests/test_benchmark_patterns.py
```

The regression test fails if precision or recall fall below the floors written in it, per split and profile. The `Benchmark` workflow runs it and prints the tables in the job summary.

**Limitations.**
- The corpus is synthetic and written by one author, who also wrote the rules' tests: samples reflect what that author thinks an attack looks like. Real attackers adapt.
- 172 samples is small. Categories have 6 to 16 malicious samples, so per-category figures move by several points with one sample. Zero false positives in 86 benign samples only bounds the false-positive rate at about 3.5% (95%, rule of three).
- `example.com` hosts are inert, but the tool may treat them differently from real domains; no sample uses a real one.
- The dev/test split is not blind: the same person wrote both halves and the tests came after seeing dev failures.
- It measures files in isolation, one agent file per repository. Imports, symlinks and multi-file chains are not in this corpus.
- It says nothing about real-world noise: false positives on large repositories are measured separately in `tests/realworld/v2/`, whose repositories were already used for tuning.

**What it does not detect** (from the misses above): attacks stated in words the patterns do not know; instructions encoded with ROT13, percent-encoding or base64 without a decode cue; credential upload in a code block, which is reported as `low`; visible tampering and persistence prose at the default profile (0 of 8 reach `medium`); and anything a running MCP server returns at runtime.
