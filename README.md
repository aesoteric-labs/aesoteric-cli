# Aesoteric CLI (`aesoteric-cli`)

Open-source multi-agent code review, automation, and Daybreak security engine (`@aesoteric/core`, `@aesoteric/cli`, `@aesoteric/action`, `@aesoteric/integrations`), powered by [`@earendil-works/pi-durable`](https://github.com/earendil-works/pi) and Aesoteric (`DeepSeek-V4.1-Flash-1214-aeso`).

## Packages

| Package | Description |
|---|---|
| [`@aesoteric/core`](./packages/core) | Shared engine: `RunStateStore` (`LocalSqliteStore`), `AgentRuntime`, `ContextSource`, hardened `DockerSandboxRunner`, canonical `Finding` + SARIF 2.1.0 + formatters, `WriteAuthorization` actor gate, and composable `review` / `agent` / `security` workflows. |
| [`@aesoteric/cli`](./packages/cli) | Local developer & CI CLI (`aesoteric`): `login`, `account` (`whoami`), `install-github-action` (`install-action`), `review`, `ultrareview`, `agent`, `fix`, and `security <threat-model\|scan\|validate\|remediate\|triage-alert>`. |
| [`@aesoteric/action`](./packages/action) | Self-contained `node24` GitHub Action (`aesoteric-action@v1`): PR code review (inline + sticky comments, SARIF, `fail_on`), structured `agent` automation, and interactive `@aesoteric` `tag` mode. |
| [`@aesoteric/integrations`](./packages/integrations) | Thin skills/rules for Pi, Claude Code, OpenCode, and Cursor invoking `aesoteric review --agent`. |

## Pricing & API Key Setup

`aesoteric-cli` and `aesoteric-action@v1` are open-source (MIT) and connect directly to `https://api.aesoteric.ai/v1` using raw API token pricing on `DeepSeek-V4.1-Flash-1214-aeso`:

- **Raw token pricing:** `$0.32` input / `$0.008` cached input / `$1.31` output per 1M tokens (typically `~$0.10–$0.25 / review` thanks to cross-agent KV prefix caching).
- **Staking & privacy:** Eligible for `$AIKEK` staking-allowance compute credits and cash balances, with **strict Zero Data Retention (ZDR)**.
- **Get an API key:** Run `aesoteric login` (1-click browser sign-in) or create a key manually at [`https://app.aesoteric.ai/keys`](https://app.aesoteric.ai/keys)
- **Full documentation:** [`https://docs.aesoteric.ai/code-review`](https://docs.aesoteric.ai/code-review)

> Prefer zero-YAML managed GitHub PR reviews? **Aesoteric Managed Cloud Code Review** (Coming Soon — flat `$0.75` Standard / `$3.00` Ultra cash per review, zero YAML): [`https://aesoteric.ai/code-review`](https://aesoteric.ai/code-review).

## Quick Start

Install the CLI globally (Node.js `>= 22.19.0`) or invoke it directly with `npx`:

```bash
npm install -g @aesoteric/cli
# or run without installing globally:
npx @aesoteric/cli login
```

```bash
# 1-click browser login (saves key to ~/.config/aesoteric/config.json with chmod 600 & checks account status)
aesoteric login

# Non-interactive / CI login with an existing API key
aesoteric login --api-key "$AESOTERIC_API_KEY"

# Inspect active account, bound staking wallet, daily allowance, and billing status
aesoteric account          # alias: aesoteric whoami
aesoteric account --json   # structured JSON output (never prints raw API key)

# 1-click GitHub Action installer (generates workflow, sets AESOTERIC_API_KEY via gh, optional --pr)
aesoteric install-github-action           # alias: aesoteric install-action
aesoteric install-github-action --dry-run # preview planned actions and workflow YAML without touching disk/GitHub

# Review uncommitted local changes
aesoteric review --uncommitted

# Review current branch vs main with NDJSON output for coding agents
aesoteric review --base main --agent

# Full-depth review (--level auto|quick|standard|deep|ultra; ultra aliases deep)
aesoteric review --base main --level ultra

# Emit deterministic SARIF 2.1.0 and fail CI on high/critical findings (exit code 2)
aesoteric review --base main --sarif --out-sarif review.sarif.json --fail-on high

# Daybreak security workflows
aesoteric security threat-model --repo . --out THREAT_MODEL.md
aesoteric security scan --repo . --validate-sandbox
aesoteric security triage-alert --repo . --alert results.sarif.json
```

### Developing from Source

```bash
npm install
npm run build
npm run typecheck
npm test
```

## Security Guarantees

- **Strict tool-capability isolation:** Read-only review, threat-model, scan, and alert-triage runs never expose write, push, or shell tools.
- **Core write-actor gate:** Direct host working-tree writes (`--fix`) are permitted only on local targets (`--uncommitted`, `--base`, `--commit`). Running `--fix` against remote `--pr` targets is refused unless executed inside `DockerSandboxRunner` (`--network=none`, non-root UID, `--read-only`, `--cap-drop=ALL`).
- **Base-ref policy confinement:** `REVIEW.md`, `AGENTS.md`, `CLAUDE.md`, and `THREAT_MODEL.md` are loaded strictly from `baseSha` via `git ls-tree` + `git show`.
- **Zero-Data-Retention inference & local state hygiene:** Local SQLite state lives under `~/.cache/aesoteric/` (`chmod 600`, never inside git working trees) with TTL expiry and `--ephemeral` immediate deletion.

## Documentation

- [Code Review Docs](https://docs.aesoteric.ai/code-review) — Guides, CLI reference, and GitHub Action setup
- [ARCHITECTURE.md](./ARCHITECTURE.md) — OSS module boundaries & locked `@aesoteric/core` interfaces
- [SECURITY.md](./SECURITY.md) — Vulnerability disclosure & security invariants
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Development setup & PR guidelines
