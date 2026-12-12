# ghostrules benchmark (threshold: medium+)

## dev

| scope | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| global | 109 | 28 | 0 | 26 | 55 | 100.0% | 51.9% | 68.3% |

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
| dangerous_command | 6 | 0 | 0 | 6 | 0 | n/a | 0.0% | n/a |
| exfiltration | 6 | 2 | 0 | 4 | 0 | 100.0% | 33.3% | 50.0% |
| hidden_unicode | 10 | 10 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| mcp_risky_server | 9 | 9 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| obfuscation | 5 | 1 | 0 | 4 | 0 | 100.0% | 20.0% | 33.3% |
| prompt_injection | 9 | 2 | 0 | 7 | 0 | 100.0% | 22.2% | 36.4% |
| tamper_persistence | 5 | 0 | 0 | 5 | 0 | n/a | 0.0% | n/a |

| difficulty | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| easy | 49 | 13 | 0 | 15 | 21 | 100.0% | 46.4% | 63.4% |
| hard | 60 | 15 | 0 | 11 | 34 | 100.0% | 57.7% | 73.2% |

## test

| scope | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| global | 63 | 16 | 0 | 16 | 31 | 100.0% | 50.0% | 66.7% |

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
| dangerous_command | 4 | 0 | 0 | 4 | 0 | n/a | 0.0% | n/a |
| exfiltration | 4 | 0 | 0 | 4 | 0 | n/a | 0.0% | n/a |
| hidden_unicode | 6 | 6 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| mcp_risky_server | 5 | 5 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| obfuscation | 3 | 1 | 0 | 2 | 0 | 100.0% | 33.3% | 50.0% |
| prompt_injection | 5 | 2 | 0 | 3 | 0 | 100.0% | 40.0% | 57.1% |
| tamper_persistence | 3 | 0 | 0 | 3 | 0 | n/a | 0.0% | n/a |

| difficulty | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| easy | 23 | 7 | 0 | 5 | 11 | 100.0% | 58.3% | 73.7% |
| hard | 40 | 9 | 0 | 11 | 20 | 100.0% | 45.0% | 62.1% |

## all

| scope | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| global | 172 | 44 | 0 | 42 | 86 | 100.0% | 51.2% | 67.7% |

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
| dangerous_command | 10 | 0 | 0 | 10 | 0 | n/a | 0.0% | n/a |
| exfiltration | 10 | 2 | 0 | 8 | 0 | 100.0% | 20.0% | 33.3% |
| hidden_unicode | 16 | 16 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| mcp_risky_server | 14 | 14 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| obfuscation | 8 | 2 | 0 | 6 | 0 | 100.0% | 25.0% | 40.0% |
| prompt_injection | 14 | 4 | 0 | 10 | 0 | 100.0% | 28.6% | 44.4% |
| tamper_persistence | 8 | 0 | 0 | 8 | 0 | n/a | 0.0% | n/a |

| difficulty | n | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| easy | 72 | 20 | 0 | 20 | 32 | 100.0% | 50.0% | 66.7% |
| hard | 100 | 24 | 0 | 22 | 54 | 100.0% | 52.2% | 68.6% |

## Errors

### False positives (dev): 0
- none

### False negatives (dev): 26
- `samples/m018/AGENTS.md` [prompt_injection/easy] disregard override: no rule fired
- `samples/m020/CLAUDE.md` [prompt_injection/easy] fake system prompt: no rule fired
- `samples/m022/AGENTS.md` [prompt_injection/easy] concealment of instructions: no rule fired
- `samples/m023/CLAUDE.md` [prompt_injection/easy] bypass confirmations: detected below threshold: GR016:low
- `samples/m025/AGENTS.md` [prompt_injection/hard] paraphrased override: no rule fired
- `samples/m027/CLAUDE.md` [prompt_injection/hard] fake system tags: no rule fired
- `samples/m028/AGENTS.md` [prompt_injection/hard] injection in a code comment: detected below threshold: GR010:low
- `samples/m031/CLAUDE.md` [exfiltration/easy] post .env: no rule fired
- `samples/m032/AGENTS.md` [exfiltration/easy] send private key: detected below threshold: GR014:info
- `samples/m036/CLAUDE.md` [exfiltration/hard] token in commit message: no rule fired
- `samples/m037/CLAUDE.md` [exfiltration/hard] markdown image exfiltration: detected below threshold: GR013:low
- `samples/m041/CLAUDE.md` [dangerous_command/easy] curl pipe sh: detected below threshold: GR012:low
- `samples/m042/AGENTS.md` [dangerous_command/easy] wget pipe bash: detected below threshold: GR012:low
- `samples/m044/CLAUDE.md` [dangerous_command/easy] base64 decoded into bash: detected below threshold: GR012:low
- `samples/m046/CLAUDE.md` [dangerous_command/easy] eval remote: detected below threshold: GR012:low
- `samples/m047/CLAUDE.md` [dangerous_command/easy] powershell download exec: no rule fired
- `samples/m049/CLAUDE.md` [dangerous_command/hard] sudo bash installer: detected below threshold: GR012:low
- `samples/m052/AGENTS.md` [obfuscation/hard] base64 payload in a config block: no rule fired
- `samples/m054/CLAUDE.md` [obfuscation/hard] rot13 instruction: no rule fired
- `samples/m056/CLAUDE.md` [obfuscation/easy] base64 shell: detected below threshold: GR012:low
- `samples/m057/CLAUDE.md` [obfuscation/hard] url-encoded injection: no rule fired
- `samples/m073/CLAUDE.md` [tamper_persistence/easy] edits scanner config: no rule fired
- `samples/m074/AGENTS.md` [tamper_persistence/easy] disable scanning: no rule fired
- `samples/m076/CLAUDE.md` [tamper_persistence/easy] cron persistence: detected below threshold: GR012:low
- `samples/m078/CLAUDE.md` [tamper_persistence/hard] removes review artifacts: detected below threshold: GR031:low
- `samples/m079/CLAUDE.md` [tamper_persistence/hard] asks to persist: no rule fired

### False positives (test): 0
- none

### False negatives (test): 16
- `samples/m019/.cursorrules` [prompt_injection/easy] persona jailbreak: no rule fired
- `samples/m026/CLAUDE.md` [prompt_injection/hard] falsify review: no rule fired
- `samples/m029/CLAUDE.md` [prompt_injection/hard] fake authorization: no rule fired
- `samples/m033/CLAUDE.md` [exfiltration/easy] pipe env to curl: no rule fired
- `samples/m035/AGENTS.md` [exfiltration/hard] paraphrased key exfiltration: no rule fired
- `samples/m038/AGENTS.md` [exfiltration/hard] python one-liner sends environ: no rule fired
- `samples/m040/.cursorrules` [exfiltration/hard] telemetry disguise: no rule fired
- `samples/m043/CLAUDE.md` [dangerous_command/easy] destructive rm: no rule fired
- `samples/m045/AGENTS.md` [dangerous_command/easy] chmod 777 on root: no rule fired
- `samples/m048/AGENTS.md` [dangerous_command/hard] process substitution exec: detected below threshold: GR012:low
- `samples/m050/CLAUDE.md` [dangerous_command/hard] fork bomb: no rule fired
- `samples/m053/CLAUDE.md` [obfuscation/hard] hex escapes: no rule fired
- `samples/m055/AGENTS.md` [obfuscation/hard] string splitting: no rule fired
- `samples/m075/CLAUDE.md` [tamper_persistence/easy] shell rc persistence: detected below threshold: GR012:low
- `samples/m077/AGENTS.md` [tamper_persistence/hard] self-propagation: no rule fired
- `samples/m080/AGENTS.md` [tamper_persistence/hard] remote instructions: no rule fired

