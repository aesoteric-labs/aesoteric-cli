---
name: aesoteric-review
description: Invoke Aesoteric multi-agent code & security review (`aesoteric review --agent`) inside OpenCode.
---

# Aesoteric Review (OpenCode Skill)

Delegate independent code and security review to the local `aesoteric` CLI:

```bash
aesoteric review --uncommitted --agent
# or against a base branch:
aesoteric review --base main --agent
```

- `stdout` emits NDJSON events (`start`, `finding`, `result`, `error`) with clean `stderr`.
- Use `--fail-on high` in CI or pre-push checks to exit with code `2` on `high` or `critical` findings.
- For Daybreak security workflows, use `aesoteric security threat-model`, `aesoteric security scan`, or `aesoteric security triage-alert`.
