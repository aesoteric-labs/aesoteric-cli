---
name: aesoteric-review
description: Second-opinion multi-agent code & security review via `aesoteric review --agent` (Zero Data Retention).
---

# Aesoteric Review (Claude Code Skill)

Run `aesoteric review` via Bash to get an independent multi-lens review (Triage -> Parallel Finders -> Parallel Verifiers -> Adversarial Tie-Breaker) on the repository.

## Commands

```bash
# Review uncommitted working-tree changes
aesoteric review --uncommitted --agent

# Review current branch against main
aesoteric review --base main --agent

# Output deterministic SARIF 2.1.0
aesoteric review --base main --sarif --out-sarif review.sarif.json
```

## Handling Results

1. Parse the NDJSON lines emitted on `stdout` (`type === "finding"` and `type === "result"`).
2. Present verified findings grouped by `severity` (`critical` / `high` / `medium` / `low` / `info`) and `origin` (`introduced` vs `pre_existing`).
3. If the user asks to fix local findings, either edit directly or run `aesoteric fix --session <sessionId>` on local branches only.
