# `@aesoteric/core`

Shared TypeScript (strict ESM, Node.js >= 22.19) multi-agent review, automation, and Daybreak security engine powering `@aesoteric/cli`, `@aesoteric/action`, and `@aesoteric/integrations`.

## Key Contracts

- **`RunStateStore` & `LocalSqliteStore`**: Tenant-scoped checkpoints, finding sessions, and records with `chmod 600` SQLite hygiene (including WAL/SHM sidecars), lazy + batch TTL expiry, `ttlSec: 0` immediate deletion, full keyspace deletes, and in-process `node:sqlite` warning suppression.
- **`AgentRuntime` & `PiDurableAgentRuntime`**: Durable task execution with `AbortSignal` propagation, OpenAI Chat Completions + Anthropic Messages adapters, `DeepSeek-V4.1-Flash-1214-aeso` model-card sampling (`temp=1.0`, `top_p=0.95`, `effort="high"`), parallel tool execution, and 65,536-token thinking/output headroom.
- **`ContextSource` & `WorkSnapshot`**: Local git diffs (`uncommitted`, `base`, `commit`, `range`), remote GitHub PRs (REST API + `gh` fallback into ephemeral worktrees), full repositories, and secret-scanned `<100 MB` Ultrareview bundles.
- **`SandboxRunner` & `DockerSandboxRunner`**: Air-gapped container execution (`--network=none`, `--read-only`, `--cap-drop=ALL`, non-root UID, host-side immutable diff baseline).
- **`Finding` & Formatters**: Canonical severity (`critical > high > medium > low > info`) separated from origin (`introduced | pre_existing`), deterministic SARIF 2.1.0, Markdown, NDJSON, and pure GitHub inline comment positioning.
- **`WriteAuthorization`**: Hard capability boundary refusing write/exec actions by default, blocking bots/forks/non-write humans, and refusing host working-tree edits for remote PR targets.
