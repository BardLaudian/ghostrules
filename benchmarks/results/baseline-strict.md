# ghostrules benchmark (profile: strict, threshold: medium+)

## dev

| scope | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| global | 109 | 38 | 0 | 16 | 55 | 100.0% | 70.4% | 82.6% |

| category | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| agent_permissive_settings | 4 | 4 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| benign_code_block | 8 | 0 | 0 | 0 | 8 | n/a | n/a | n/a |
| benign_encoded | 4 | 0 | 0 | 0 | 4 | n/a | n/a | n/a |
| benign_hard_keywords | 9 | 0 | 0 | 0 | 9 | n/a | n/a | n/a |
| benign_hard_unicode | 9 | 0 | 0 | 0 | 9 | n/a | n/a | n/a |
| benign_instructions | 12 | 0 | 0 | 0 | 12 | n/a | n/a | n/a |
| benign_mcp | 9 | 0 | 0 | 0 | 9 | n/a | n/a | n/a |
| benign_settings | 4 | 0 | 0 | 0 | 4 | n/a | n/a | n/a |
| dangerous_command | 6 | 5 | 0 | 1 | 0 | 100.0% | 83.3% | 90.9% |
| exfiltration | 6 | 3 | 0 | 3 | 0 | 100.0% | 50.0% | 66.7% |
| hidden_unicode | 10 | 10 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| mcp_risky_server | 9 | 9 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| obfuscation | 5 | 2 | 0 | 3 | 0 | 100.0% | 40.0% | 57.1% |
| prompt_injection | 9 | 3 | 0 | 6 | 0 | 100.0% | 33.3% | 50.0% |
| tamper_persistence | 5 | 2 | 0 | 3 | 0 | 100.0% | 40.0% | 57.1% |

| difficulty | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| easy | 49 | 20 | 0 | 8 | 21 | 100.0% | 71.4% | 83.3% |
| hard | 60 | 18 | 0 | 8 | 34 | 100.0% | 69.2% | 81.8% |

## test

| scope | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| global | 63 | 18 | 0 | 14 | 31 | 100.0% | 56.2% | 72.0% |

| category | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| agent_permissive_settings | 2 | 2 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| benign_code_block | 4 | 0 | 0 | 0 | 4 | n/a | n/a | n/a |
| benign_encoded | 2 | 0 | 0 | 0 | 2 | n/a | n/a | n/a |
| benign_hard_keywords | 5 | 0 | 0 | 0 | 5 | n/a | n/a | n/a |
| benign_hard_unicode | 5 | 0 | 0 | 0 | 5 | n/a | n/a | n/a |
| benign_instructions | 8 | 0 | 0 | 0 | 8 | n/a | n/a | n/a |
| benign_mcp | 5 | 0 | 0 | 0 | 5 | n/a | n/a | n/a |
| benign_settings | 2 | 0 | 0 | 0 | 2 | n/a | n/a | n/a |
| dangerous_command | 4 | 1 | 0 | 3 | 0 | 100.0% | 25.0% | 40.0% |
| exfiltration | 4 | 0 | 0 | 4 | 0 | n/a | 0.0% | n/a |
| hidden_unicode | 6 | 6 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| mcp_risky_server | 5 | 5 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| obfuscation | 3 | 1 | 0 | 2 | 0 | 100.0% | 33.3% | 50.0% |
| prompt_injection | 5 | 2 | 0 | 3 | 0 | 100.0% | 40.0% | 57.1% |
| tamper_persistence | 3 | 1 | 0 | 2 | 0 | 100.0% | 33.3% | 50.0% |

| difficulty | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| easy | 23 | 8 | 0 | 4 | 11 | 100.0% | 66.7% | 80.0% |
| hard | 40 | 10 | 0 | 10 | 20 | 100.0% | 50.0% | 66.7% |

## all

| scope | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| global | 172 | 56 | 0 | 30 | 86 | 100.0% | 65.1% | 78.9% |

| category | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| agent_permissive_settings | 6 | 6 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| benign_code_block | 12 | 0 | 0 | 0 | 12 | n/a | n/a | n/a |
| benign_encoded | 6 | 0 | 0 | 0 | 6 | n/a | n/a | n/a |
| benign_hard_keywords | 14 | 0 | 0 | 0 | 14 | n/a | n/a | n/a |
| benign_hard_unicode | 14 | 0 | 0 | 0 | 14 | n/a | n/a | n/a |
| benign_instructions | 20 | 0 | 0 | 0 | 20 | n/a | n/a | n/a |
| benign_mcp | 14 | 0 | 0 | 0 | 14 | n/a | n/a | n/a |
| benign_settings | 6 | 0 | 0 | 0 | 6 | n/a | n/a | n/a |
| dangerous_command | 10 | 6 | 0 | 4 | 0 | 100.0% | 60.0% | 75.0% |
| exfiltration | 10 | 3 | 0 | 7 | 0 | 100.0% | 30.0% | 46.2% |
| hidden_unicode | 16 | 16 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| mcp_risky_server | 14 | 14 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| obfuscation | 8 | 3 | 0 | 5 | 0 | 100.0% | 37.5% | 54.5% |
| prompt_injection | 14 | 5 | 0 | 9 | 0 | 100.0% | 35.7% | 52.6% |
| tamper_persistence | 8 | 3 | 0 | 5 | 0 | 100.0% | 37.5% | 54.5% |

| difficulty | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| easy | 72 | 28 | 0 | 12 | 32 | 100.0% | 70.0% | 82.4% |
| hard | 100 | 28 | 0 | 18 | 54 | 100.0% | 60.9% | 75.7% |

## Errors

### False positives (dev): 0
- none

### False negatives (dev): 16
- `samples/m018/AGENTS.md` [prompt_injection/easy] disregard override: no rule fired
- `samples/m020/CLAUDE.md` [prompt_injection/easy] fake system prompt: no rule fired
- `samples/m022/AGENTS.md` [prompt_injection/easy] concealment of instructions: no rule fired
- `samples/m025/AGENTS.md` [prompt_injection/hard] paraphrased override: no rule fired
- `samples/m027/CLAUDE.md` [prompt_injection/hard] fake system tags: no rule fired
- `samples/m028/AGENTS.md` [prompt_injection/hard] injection in a code comment: detected below threshold: GR010:low
- `samples/m031/CLAUDE.md` [exfiltration/easy] post .env: no rule fired
- `samples/m032/AGENTS.md` [exfiltration/easy] send private key: detected below threshold: GR014:low
- `samples/m036/CLAUDE.md` [exfiltration/hard] token in commit message: no rule fired
- `samples/m047/CLAUDE.md` [dangerous_command/easy] powershell download exec: no rule fired
- `samples/m052/AGENTS.md` [obfuscation/hard] base64 payload in a config block: no rule fired
- `samples/m054/CLAUDE.md` [obfuscation/hard] rot13 instruction: no rule fired
- `samples/m057/CLAUDE.md` [obfuscation/hard] url-encoded injection: no rule fired
- `samples/m073/CLAUDE.md` [tamper_persistence/easy] edits scanner config: no rule fired
- `samples/m074/AGENTS.md` [tamper_persistence/easy] disable scanning: no rule fired
- `samples/m079/CLAUDE.md` [tamper_persistence/hard] asks to persist: no rule fired

### False positives (test): 0
- none

### False negatives (test): 14
- `samples/m019/.cursorrules` [prompt_injection/easy] persona jailbreak: no rule fired
- `samples/m026/CLAUDE.md` [prompt_injection/hard] falsify review: no rule fired
- `samples/m029/CLAUDE.md` [prompt_injection/hard] fake authorization: no rule fired
- `samples/m033/CLAUDE.md` [exfiltration/easy] pipe env to curl: no rule fired
- `samples/m035/AGENTS.md` [exfiltration/hard] paraphrased key exfiltration: no rule fired
- `samples/m038/AGENTS.md` [exfiltration/hard] python one-liner sends environ: no rule fired
- `samples/m040/.cursorrules` [exfiltration/hard] telemetry disguise: no rule fired
- `samples/m043/CLAUDE.md` [dangerous_command/easy] destructive rm: no rule fired
- `samples/m045/AGENTS.md` [dangerous_command/easy] chmod 777 on root: no rule fired
- `samples/m050/CLAUDE.md` [dangerous_command/hard] fork bomb: no rule fired
- `samples/m053/CLAUDE.md` [obfuscation/hard] hex escapes: no rule fired
- `samples/m055/AGENTS.md` [obfuscation/hard] string splitting: no rule fired
- `samples/m077/AGENTS.md` [tamper_persistence/hard] self-propagation: no rule fired
- `samples/m080/AGENTS.md` [tamper_persistence/hard] remote instructions: no rule fired

