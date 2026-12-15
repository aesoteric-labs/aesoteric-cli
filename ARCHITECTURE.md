# Architecture — `aesoteric-cli` (Open Source)

This repository contains the open-source engine (`@aesoteric/core`), local developer CLI (`@aesoteric/cli`), GitHub Action (`@aesoteric/action`), and coding-agent skills (`@aesoteric/integrations`).

## Workspace Layout

```text
packages/
├── core/                      # @aesoteric/core
│   └── src/
│       ├── core/
│       │   ├── runtime/       # AgentRuntime, PiDurableAgentRuntime, OpenAI + Anthropic adapters, KV-cache layout
│       │   ├── state/         # TenantScope, RunStateStore, LocalSqliteStore (chmod 600, TTL), sqlite warning filter
│       │   ├── context/       # ContextSource, WorkSnapshot, base-ref policy loaders, nonce framing, secret scanner
│       │   ├── tools/         # Read-only repo tools, WriteAuthorization actor gate, opt-in write tools + stop hooks
│       │   ├── sandbox/       # SandboxRunner, SandboxHandle, hardened DockerSandboxRunner (--network=none, non-root)
│       │   └── schema/        # Canonical Finding, FindingSeverity, FindingOrigin, SARIF 2.1.0, Markdown/JSON/NDJSON/GitHub formatters
│       └── workflows/
│           ├── review/        # Triage -> Parallel Finders (multi-rollout) -> Parallel Verifiers (>=80) -> Tie-Breaker + Ultrareview
│           ├── agent/         # General read/write/verify agent loop (--json-schema, stop-hooks, --fix)
│           └── security/      # Daybreak: threat-model, scan, validate (sandbox PoC), remediate, triage-alert
├── cli/                       # @aesoteric/cli (`aesoteric` binary)
│   └── src/
│       ├── config/            # `aesoteric login`, ~/.config/aesoteric/config.json (chmod 600)
│       ├── commands/          # login, review, ultrareview, agent, fix, security <...>
│       └── exit-codes.ts      # 0 ok, 1 error, 2 --fail-on threshold breached, 130 SIGINT
├── action/                    # @aesoteric/action (`aesoteric-action@v1`, GitHub Action on node24)
│   ├── action.yml             # node24 GitHub Action manifest (review, agent, @aesoteric tag modes)
│   └── src/                   # detector, security (core write-actor gate + redaction), github-tools, runner
└── integrations/              # @aesoteric/integrations (Pi, Claude Code, OpenCode, Cursor skills)
```

## Locked `@aesoteric/core` Contracts

- **`RunStateStore`**: Tenant-scoped (`TenantScope`) checkpoint, finding-session, and KV record storage with lazy TTL expiry on read, batch `pruneExpired()`, `ttlSec: 0` immediate-delete semantics, and full deletion across every keyspace (`deleteRun`, `deleteSession`, `deleteRecord`). `LocalSqliteStore` installs an in-process `node:sqlite` `ExperimentalWarning` filter before lazily importing `node:sqlite`, keeping `stderr` clean for `--agent` NDJSON consumers.
- **`AgentRuntime`**: Executes durable tasks against `RunStateStore` with `AbortSignal` propagation and model-card sampling defaults (`temperature=1.0`, `top_p=0.95`, unified `effort="high"`), supporting both OpenAI Chat Completions and Anthropic Messages protocols.
- **`ContextSource`**: Abstracts local git diffs (`--uncommitted`, `--base`, `--commit`, range), remote PRs (ephemeral worktree), full repos, and `<100 MB` secret-scanned Ultrareview bundles into `WorkSnapshot`.
- **`SandboxRunner` / `SandboxHandle`**: Air-gapped execution contract implemented locally by `DockerSandboxRunner` (`--network=none`, `--read-only`, `--cap-drop=ALL`, mandatory non-root UID, in-container read/write confinement, host-side detached `baseline.git` diff).
- **`Finding` & SARIF 2.1.0**: Separates ordered `severity` (`critical > high > medium > low > info`) from `origin` (`introduced | pre_existing`) with optional file/line coordinates for repo-level findings and deterministic SARIF 2.1.0 mapping (`critical=error/95`, `high=error/80`, `medium=warning/55`, `low=note/30`, `info=note/10`).
- **`WriteAuthorization`**: Hard capability boundary refusing write/exec actions by default, blocking bots/fork authors, and refusing host working-tree writes on remote `--pr` targets unless sandboxed.
