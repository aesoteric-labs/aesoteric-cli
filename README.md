# Aesoteric CLI (`aesoteric-cli`)

Open-source multi-agent code review, automation, and Daybreak security engine (`@aesoteric/core`, `@aesoteric/cli`, `@aesoteric/action`, `@aesoteric/integrations`), powered by [`@earendil-works/pi-durable`](https://github.com/earendil-works/pi) and Aesoteric (`DeepSeek-V4.1-Flash-1214-aeso`).

## Packages

| Package | Description |
|---|---|
| [`@aesoteric/core`](./packages/core) | Shared engine: `RunStateStore` (`LocalSqliteStore`), `AgentRuntime`, `ContextSource`, hardened `DockerSandboxRunner`, canonical `Finding` + SARIF 2.1.0 + formatters, `WriteAuthorization` actor gate, and composable `review` / `agent` / `security` workflows. |
| [`@aesoteric/cli`](./packages/cli) | Local developer & CI CLI (`aesoteric`): `login`, `review`, `ultrareview`, `agent`, `fix`, and `security <threat-model\|scan\|validate\|remediate\|triage-alert>`. |
| [`@aesoteric/action`](./packages/action) | Self-contained `node24` GitHub Action (`aesoteric-action@v1`): PR code review (inline + sticky comments, SARIF, `fail_on`), structured `agent` automation, and interactive `@aesoteric` `tag` mode. |
| [`@aesoteric/integrations`](./packages/integrations) | Thin skills/rules for Pi, Claude Code, OpenCode, and Cursor invoking `aesoteric review --agent`. |

## Quick Start

```bash
npm install
npm run build
npm run typecheck
npm test
```

```bash
# Save API key (~/.config/aesoteric/config.json, chmod 600)
aesoteric login --api-key "$AESOTERIC_API_KEY"

# Review uncommitted local changes
aesoteric review --uncommitted

# Review current branch vs main with NDJSON output for coding agents
aesoteric review --base main --agent

# Emit deterministic SARIF 2.1.0 and fail CI on high/critical findings (exit code 2)
aesoteric review --base main --sarif --out-sarif review.sarif.json --fail-on high

# Daybreak security workflows
aesoteric security threat-model --repo . --out THREAT_MODEL.md
aesoteric security scan --repo . --validate-sandbox
aesoteric security triage-alert --repo . --alert results.sarif.json
```

## Security Guarantees

- **Strict tool-capability isolation:** Read-only review, threat-model, scan, and alert-triage runs never expose write, push, or shell tools.
- **Core write-actor gate:** Direct host working-tree writes (`--fix`) are permitted only on local targets (`--uncommitted`, `--base`, `--commit`). Running `--fix` against remote `--pr` targets is refused unless executed inside `DockerSandboxRunner` (`--network=none`, non-root UID, `--read-only`, `--cap-drop=ALL`).
- **Base-ref policy confinement:** `REVIEW.md`, `AGENTS.md`, `CLAUDE.md`, and `THREAT_MODEL.md` are loaded strictly from `baseSha` via `git ls-tree` + `git show`.
- **Zero-Data-Retention inference & local state hygiene:** Local SQLite state lives under `~/.cache/aesoteric/` (`chmod 600`, never inside git working trees) with TTL expiry and `--ephemeral` immediate deletion.

## Documentation

- [ARCHITECTURE.md](./ARCHITECTURE.md) — OSS module boundaries & locked `@aesoteric/core` interfaces
- [SECURITY.md](./SECURITY.md) — Vulnerability disclosure & security invariants
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Development setup & PR guidelines
