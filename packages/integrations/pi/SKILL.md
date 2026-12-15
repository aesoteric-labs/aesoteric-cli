---
name: aesoteric-review
description: Run an independent multi-agent Aesoteric code & security review on local uncommitted changes, a branch diff, commit, or PR using `aesoteric review --agent`.
---

# Aesoteric Code Review (Pi Skill)

Use this skill when the user asks for a second-opinion code review, pre-push review, or security audit on the current repository.

## Invocation

Run the local Aesoteric CLI in NDJSON `--agent` mode so progress and structured findings stream cleanly:

```bash
# Uncommitted changes
aesoteric review --uncommitted --agent

# Branch changes against main
aesoteric review --base main --agent

# Single commit
aesoteric review --commit HEAD --agent

# Remote PR (read-only; never runs untrusted PR tests on host)
aesoteric review --pr <number> --agent
```

## Interpreting Output

Each line on `stdout` is a JSON object (`start`, `progress`, `finding`, `result`, `error`).
- Summarize findings ordered by severity (`critical`, `high`, `medium`, `low`, `info`), distinguishing `origin: "introduced"` from `origin: "pre_existing"`.
- Cite exact `file:startLine-endLine`, `category`, `confidence`, and any `attackPath` or `suggestedPatch`.
- Exit code `2` indicates `--fail-on <severity>` threshold was breached.
- Never run `--fix` directly on a remote `--pr` target without `--sandbox`.
